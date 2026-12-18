//! Minimal generic-netlink / nl80211 encoding and parsing (Linux Wi-Fi read path, ADR 005).
//!
//! Pure byte handling, compiled and unit-tested on every OS; the socket I/O is in `linux.rs`.
//! Only the handful of commands and attributes needed for the connection state are covered:
//! `GET_INTERFACE` (SSID, frequency, width), `GET_STATION` (BSSID, signal, TX rate) and
//! `GET_SURVEY` (noise). Constants: `linux/netlink.h`, `linux/genetlink.h`, `linux/nl80211.h`.

use super::{ApiCall, Band, WifiConnection};

pub const NLMSG_HDR_LEN: usize = 16;
pub const GENL_HDR_LEN: usize = 4;

pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const GENL_ID_CTRL: u16 = 0x10;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

pub const NL80211_CMD_GET_INTERFACE: u8 = 5;
pub const NL80211_CMD_GET_STATION: u8 = 17;
pub const NL80211_CMD_GET_SURVEY: u8 = 50;

pub const NL80211_ATTR_IFINDEX: u16 = 3;
pub const NL80211_ATTR_IFNAME: u16 = 4;
pub const NL80211_ATTR_IFTYPE: u16 = 5;
pub const NL80211_ATTR_MAC: u16 = 6;
pub const NL80211_ATTR_STA_INFO: u16 = 21;
pub const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
pub const NL80211_ATTR_SSID: u16 = 52;
pub const NL80211_ATTR_SURVEY_INFO: u16 = 84;
pub const NL80211_ATTR_CHANNEL_WIDTH: u16 = 159;

pub const NL80211_IFTYPE_STATION: u32 = 2;

pub const NL80211_STA_INFO_SIGNAL: u16 = 7;
pub const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
pub const NL80211_STA_INFO_SIGNAL_AVG: u16 = 13;
pub const NL80211_RATE_INFO_BITRATE: u16 = 1;
pub const NL80211_RATE_INFO_BITRATE32: u16 = 5;

pub const NL80211_SURVEY_INFO_FREQUENCY: u16 = 1;
pub const NL80211_SURVEY_INFO_NOISE: u16 = 2;
pub const NL80211_SURVEY_INFO_IN_USE: u16 = 3;

/// Attribute type bits: the top two are the "nested" and "network byte order" flags.
const NLA_TYPE_MASK: u16 = 0x3fff;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Appends one attribute (`nla_len`, `nla_type`, payload, padding).
pub fn push_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align4(out.len()), 0);
}

/// Builds a generic-netlink request: `nlmsghdr` + `genlmsghdr` + attributes.
pub fn build_request(
    family: u16,
    flags: u16,
    seq: u32,
    cmd: u8,
    attrs: &[(u16, &[u8])],
) -> Vec<u8> {
    let mut out = vec![0u8; NLMSG_HDR_LEN];
    out.extend_from_slice(&[cmd, 1, 0, 0]); // cmd, version 1, reserved
    for (kind, payload) in attrs {
        push_attr(&mut out, *kind, payload);
    }
    let len = out.len() as u32;
    out[0..4].copy_from_slice(&len.to_ne_bytes());
    out[4..6].copy_from_slice(&family.to_ne_bytes());
    out[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
    out[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid stays 0: the kernel fills in the port id.
    out
}

/// One netlink message from a receive buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    pub kind: u16,
    pub seq: u32,
    /// Everything after the 16-byte `nlmsghdr`.
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    /// `NLMSG_ERROR` with a non-zero code (a negative errno).
    Kernel(i32),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Truncated => f.write_str("truncated netlink message"),
            ParseError::Kernel(code) => write!(f, "kernel error {code}"),
        }
    }
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(buf.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}

/// Splits a receive buffer into messages.
pub fn split_messages(mut buf: &[u8]) -> Result<Vec<Message<'_>>, ParseError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let len = u32_at(buf, 0).ok_or(ParseError::Truncated)? as usize;
        if len < NLMSG_HDR_LEN || len > buf.len() {
            return Err(ParseError::Truncated);
        }
        out.push(Message {
            kind: u16_at(buf, 4).ok_or(ParseError::Truncated)?,
            seq: u32_at(buf, 8).ok_or(ParseError::Truncated)?,
            payload: &buf[NLMSG_HDR_LEN..len],
        });
        buf = &buf[align4(len).min(buf.len())..];
    }
    Ok(out)
}

/// Error code of an `NLMSG_ERROR` message: `Ok(())` for an ACK (code 0).
pub fn error_code(msg: &Message<'_>) -> Result<(), ParseError> {
    let code = u32_at(msg.payload, 0).ok_or(ParseError::Truncated)? as i32;
    if code == 0 {
        Ok(())
    } else {
        Err(ParseError::Kernel(code))
    }
}

/// Attributes of a generic-netlink message payload (skips the `genlmsghdr`).
pub fn genl_attrs(payload: &[u8]) -> Attrs<'_> {
    Attrs(payload.get(GENL_HDR_LEN..).unwrap_or(&[]))
}

/// Iterator over `(type, payload)` of a run of netlink attributes. Stops at the first
/// malformed attribute.
#[derive(Debug, Clone, Copy)]
pub struct Attrs<'a>(pub &'a [u8]);

impl<'a> Iterator for Attrs<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let buf = self.0;
        let len = u16_at(buf, 0)? as usize;
        let kind = u16_at(buf, 2)? & NLA_TYPE_MASK;
        if len < 4 || len > buf.len() {
            self.0 = &[];
            return None;
        }
        let payload = &buf[4..len];
        self.0 = &buf[align4(len).min(buf.len())..];
        Some((kind, payload))
    }
}

fn get_u32(payload: &[u8]) -> Option<u32> {
    u32_at(payload, 0)
}

/// Signal values are `u8` attributes holding a signed dBm value.
fn get_dbm(payload: &[u8]) -> Option<i32> {
    payload.first().map(|b| i32::from(*b as i8))
}

/// Family id from a `CTRL_CMD_GETFAMILY` reply.
pub fn parse_family_id(payload: &[u8]) -> Option<u16> {
    genl_attrs(payload)
        .find(|(kind, _)| *kind == CTRL_ATTR_FAMILY_ID)
        .and_then(|(_, p)| u16_at(p, 0))
}

/// One entry of a `GET_INTERFACE` dump.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    pub ifindex: Option<u32>,
    pub ifname: Option<String>,
    pub iftype: Option<u32>,
    pub ssid: Option<Vec<u8>>,
    pub frequency_mhz: Option<u32>,
    pub channel_width_mhz: Option<u32>,
}

pub fn parse_interface(payload: &[u8]) -> Interface {
    let mut i = Interface::default();
    for (kind, p) in genl_attrs(payload) {
        match kind {
            NL80211_ATTR_IFINDEX => i.ifindex = get_u32(p),
            NL80211_ATTR_IFNAME => {
                let name = p.split(|b| *b == 0).next().unwrap_or_default();
                i.ifname = Some(String::from_utf8_lossy(name).into_owned());
            }
            NL80211_ATTR_IFTYPE => i.iftype = get_u32(p),
            NL80211_ATTR_SSID => i.ssid = Some(p.to_vec()),
            NL80211_ATTR_WIPHY_FREQ => i.frequency_mhz = get_u32(p),
            NL80211_ATTR_CHANNEL_WIDTH => i.channel_width_mhz = get_u32(p).and_then(width_mhz),
            _ => {}
        }
    }
    i
}

/// `enum nl80211_chan_width` → MHz (80+80 counts as 160).
fn width_mhz(value: u32) -> Option<u32> {
    match value {
        0 | 1 => Some(20),
        2 => Some(40),
        3 => Some(80),
        4 | 5 => Some(160),
        6 => Some(5),
        7 => Some(10),
        13 => Some(320),
        _ => None,
    }
}

/// One entry of a `GET_STATION` dump. On a station-mode interface the only "station" is the
/// access point, so `mac` is the BSSID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Station {
    pub mac: Option<[u8; 6]>,
    pub signal_dbm: Option<i32>,
    pub signal_avg_dbm: Option<i32>,
    /// Units of 100 kbit/s.
    pub tx_bitrate_100kbps: Option<u32>,
}

pub fn parse_station(payload: &[u8]) -> Station {
    let mut s = Station::default();
    for (kind, p) in genl_attrs(payload) {
        match kind {
            NL80211_ATTR_MAC => s.mac = p.get(..6).and_then(|m| m.try_into().ok()),
            NL80211_ATTR_STA_INFO => {
                for (kind, p) in Attrs(p) {
                    match kind {
                        NL80211_STA_INFO_SIGNAL => s.signal_dbm = get_dbm(p),
                        NL80211_STA_INFO_SIGNAL_AVG => s.signal_avg_dbm = get_dbm(p),
                        NL80211_STA_INFO_TX_BITRATE => {
                            let mut rate16 = None;
                            for (kind, p) in Attrs(p) {
                                match kind {
                                    NL80211_RATE_INFO_BITRATE32 => {
                                        s.tx_bitrate_100kbps = get_u32(p)
                                    }
                                    NL80211_RATE_INFO_BITRATE => {
                                        rate16 = u16_at(p, 0).map(u32::from)
                                    }
                                    _ => {}
                                }
                            }
                            s.tx_bitrate_100kbps = s.tx_bitrate_100kbps.or(rate16);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    s
}

/// One entry of a `GET_SURVEY` dump (one per channel; `in_use` marks the current one).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Survey {
    pub frequency_mhz: Option<u32>,
    pub noise_dbm: Option<i32>,
    pub in_use: bool,
}

pub fn parse_survey(payload: &[u8]) -> Survey {
    let mut s = Survey::default();
    for (kind, p) in genl_attrs(payload) {
        if kind == NL80211_ATTR_SURVEY_INFO {
            for (kind, p) in Attrs(p) {
                match kind {
                    NL80211_SURVEY_INFO_FREQUENCY => s.frequency_mhz = get_u32(p),
                    NL80211_SURVEY_INFO_NOISE => s.noise_dbm = get_dbm(p),
                    NL80211_SURVEY_INFO_IN_USE => s.in_use = true,
                    _ => {}
                }
            }
        }
    }
    s
}

/// Combines the three dumps for one interface into a [`WifiConnection`].
pub fn to_connection(
    iface: &Interface,
    station: Option<&Station>,
    surveys: &[Survey],
    api_calls: Vec<ApiCall>,
) -> WifiConnection {
    let survey = surveys.iter().find(|s| s.in_use).or_else(|| {
        surveys
            .iter()
            .find(|s| s.frequency_mhz.is_some() && s.frequency_mhz == iface.frequency_mhz)
    });
    WifiConnection {
        interface: iface.ifname.clone(),
        powered_on: None,
        ssid: iface.ssid.clone(),
        bssid: station.and_then(|s| s.mac),
        rssi_dbm: station.and_then(|s| s.signal_avg_dbm.or(s.signal_dbm)),
        noise_dbm: survey.and_then(|s| s.noise_dbm),
        channel: iface
            .frequency_mhz
            .and_then(Band::channel_from_frequency_mhz),
        band: iface.frequency_mhz.and_then(Band::from_frequency_mhz),
        channel_width_mhz: iface.channel_width_mhz,
        tx_rate_mbps: station
            .and_then(|s| s.tx_bitrate_100kbps)
            .map(|r| f64::from(r) / 10.0),
        signal_quality_percent: None,
        standard: None,
        security: None,
        api_calls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, payload) in attrs {
            push_attr(&mut out, *kind, payload);
        }
        out
    }

    /// A reply message as the kernel would send it.
    fn reply(family: u16, cmd: u8, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let refs: Vec<(u16, &[u8])> = attrs.iter().map(|(k, p)| (*k, p.as_slice())).collect();
        build_request(family, 0, 7, cmd, &refs)
    }

    #[test]
    fn request_layout() {
        let req = build_request(
            GENL_ID_CTRL,
            0,
            1,
            CTRL_CMD_GETFAMILY,
            &[(CTRL_ATTR_FAMILY_NAME, b"nl80211\0")],
        );
        // 16 (nlmsghdr) + 4 (genlmsghdr) + 4 + 8 (attribute, already aligned)
        assert_eq!(req.len(), 32);
        assert_eq!(u32_at(&req, 0), Some(32));
        assert_eq!(u16_at(&req, 4), Some(GENL_ID_CTRL));
        assert_eq!(u16_at(&req, 6), Some(NLM_F_REQUEST));
        assert_eq!(req[16], CTRL_CMD_GETFAMILY);
        assert_eq!(u16_at(&req, 20), Some(12));
        assert_eq!(&req[24..31], b"nl80211");
    }

    #[test]
    fn attributes_are_padded() {
        let mut out = Vec::new();
        push_attr(&mut out, 1, &[0xAA]);
        push_attr(&mut out, 2, &[1, 2, 3, 4, 5]);
        assert_eq!(out.len(), 8 + 12);
        let attrs: Vec<_> = Attrs(&out).collect();
        assert_eq!(attrs, vec![(1, &[0xAA][..]), (2, &[1, 2, 3, 4, 5][..])]);
    }

    #[test]
    fn malformed_attributes_stop_iteration() {
        assert_eq!(Attrs(&[2, 0, 1, 0]).count(), 0); // nla_len < 4
        assert_eq!(Attrs(&[40, 0, 1, 0, 0, 0]).count(), 0); // longer than the buffer
        assert_eq!(Attrs(&[]).count(), 0);
    }

    #[test]
    fn family_id_reply() {
        let msg = reply(
            GENL_ID_CTRL,
            1,
            &[
                (CTRL_ATTR_FAMILY_NAME, b"nl80211\0".to_vec()),
                (CTRL_ATTR_FAMILY_ID, 0x1cu16.to_ne_bytes().to_vec()),
            ],
        );
        let msgs = split_messages(&msg).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(parse_family_id(msgs[0].payload), Some(0x1c));
    }

    #[test]
    fn several_messages_and_errors() {
        let mut buf = reply(0x1c, NL80211_CMD_GET_INTERFACE, &[]);
        let mut err = vec![0u8; NLMSG_HDR_LEN];
        err.extend_from_slice(&(-95i32).to_ne_bytes()); // -EOPNOTSUPP
        err.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
        let len = err.len() as u32;
        err[0..4].copy_from_slice(&len.to_ne_bytes());
        err[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        buf.extend_from_slice(&err);

        let msgs = split_messages(&buf).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].seq, 7);
        assert_eq!(msgs[1].kind, NLMSG_ERROR);
        assert_eq!(error_code(&msgs[1]), Err(ParseError::Kernel(-95)));
        assert_eq!(split_messages(&buf[..30]), Err(ParseError::Truncated));
    }

    #[test]
    fn interface_station_survey_to_connection() {
        let iface = reply(
            0x1c,
            NL80211_CMD_GET_INTERFACE,
            &[
                (NL80211_ATTR_IFINDEX, 3u32.to_ne_bytes().to_vec()),
                (NL80211_ATTR_IFNAME, b"wlan0\0".to_vec()),
                (
                    NL80211_ATTR_IFTYPE,
                    NL80211_IFTYPE_STATION.to_ne_bytes().to_vec(),
                ),
                (NL80211_ATTR_SSID, b"ExampleNet".to_vec()),
                (NL80211_ATTR_WIPHY_FREQ, 5180u32.to_ne_bytes().to_vec()),
                (NL80211_ATTR_CHANNEL_WIDTH, 3u32.to_ne_bytes().to_vec()),
            ],
        );
        let rate = nested(&[(NL80211_RATE_INFO_BITRATE32, 8667u32.to_ne_bytes().to_vec())]);
        let sta_info = nested(&[
            (NL80211_STA_INFO_SIGNAL, vec![(-61i8) as u8]),
            (NL80211_STA_INFO_SIGNAL_AVG, vec![(-60i8) as u8]),
            (NL80211_STA_INFO_TX_BITRATE | 0x8000, rate),
        ]);
        let station = reply(
            0x1c,
            NL80211_CMD_GET_STATION,
            &[
                (NL80211_ATTR_MAC, vec![0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]),
                (NL80211_ATTR_STA_INFO | 0x8000, sta_info),
            ],
        );
        let survey = |freq: u32, noise: i8, in_use: bool| {
            let mut info = vec![
                (NL80211_SURVEY_INFO_FREQUENCY, freq.to_ne_bytes().to_vec()),
                (NL80211_SURVEY_INFO_NOISE, vec![noise as u8]),
            ];
            if in_use {
                info.push((NL80211_SURVEY_INFO_IN_USE, vec![]));
            }
            reply(
                0x1c,
                NL80211_CMD_GET_SURVEY,
                &[(NL80211_ATTR_SURVEY_INFO | 0x8000, nested(&info))],
            )
        };

        let i = parse_interface(split_messages(&iface).unwrap()[0].payload);
        assert_eq!(i.ifindex, Some(3));
        assert_eq!(i.ifname.as_deref(), Some("wlan0"));
        assert_eq!(i.iftype, Some(NL80211_IFTYPE_STATION));
        let s = parse_station(split_messages(&station).unwrap()[0].payload);
        assert_eq!(s.signal_dbm, Some(-61));
        let surveys = [
            parse_survey(split_messages(&survey(2412, -95, false)).unwrap()[0].payload),
            parse_survey(split_messages(&survey(5180, -92, true)).unwrap()[0].payload),
        ];

        let c = to_connection(&i, Some(&s), &surveys, vec![]);
        assert_eq!(c.interface.as_deref(), Some("wlan0"));
        assert_eq!(c.ssid.as_deref(), Some(&b"ExampleNet"[..]));
        assert_eq!(c.bssid, Some([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]));
        assert_eq!(c.rssi_dbm, Some(-60));
        assert_eq!(c.noise_dbm, Some(-92));
        assert_eq!(c.channel, Some(36));
        assert_eq!(c.band, Some(Band::Ghz5));
        assert_eq!(c.channel_width_mhz, Some(80));
        assert_eq!(c.tx_rate_mbps, Some(866.7));
        assert_eq!(c.snr_db(), Some(32));
    }

    #[test]
    fn legacy_16_bit_rate_and_no_station() {
        let rate = nested(&[(NL80211_RATE_INFO_BITRATE, 540u16.to_ne_bytes().to_vec())]);
        let sta_info = nested(&[(NL80211_STA_INFO_TX_BITRATE, rate)]);
        let station = reply(
            0x1c,
            NL80211_CMD_GET_STATION,
            &[(NL80211_ATTR_STA_INFO, sta_info)],
        );
        let s = parse_station(split_messages(&station).unwrap()[0].payload);
        assert_eq!(s.tx_bitrate_100kbps, Some(540));

        let c = to_connection(&Interface::default(), None, &[], vec![]);
        assert_eq!(c, WifiConnection::default());
    }
}
