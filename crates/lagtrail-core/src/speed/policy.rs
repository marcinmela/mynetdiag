//! When a speed test may start (S22, ADR 027): the user's consent, metered connections and the
//! data limits. One pure function, [`check`], called by every path that starts a test: the Tools
//! tab, the speed and bufferbloat monitors, and anything later.
//!
//! - **Consent** (DESIGN §15). M-Lab publishes every test with the client's address, so its
//!   consent names that and links to M-Lab's privacy policy; it is versioned, and a new version of
//!   the text asks again. A server of the user's own needs its own, simpler consent (the test uses
//!   data and sends it to that server). Without the consent of the chosen server's kind no test
//!   starts, and nothing is sent: not even the server lookup.
//! - **Metered connections** (PLAN S22 acceptance): disabled by default. A manual test runs on a
//!   metered connection only when the user confirms it for that one test; monitors never do (the
//!   scheduler pauses on a metered connection, ADR 019).
//! - **Data:** each test stops after [`SpeedSettings::max_mb_per_test`]; all tests of a day
//!   together, manual and scheduled, stop at [`SpeedSettings::daily_limit_mb`].

use serde::{Deserialize, Serialize};

use lagtrail_probe::speed::http::{DEFAULT_STREAMS, HttpServer};
use lagtrail_probe::speed::ndt7::Ndt7Server;

/// The version of M-Lab's consent text (`settings.ftl` / `tools.ftl`). Raise it when the text
/// changes in substance: everyone is asked again.
pub const MLAB_CONSENT_VERSION: u32 = 1;
/// The version of the consent for a server of the user's own.
pub const OWN_CONSENT_VERSION: u32 = 1;
/// The version of the consent for Cloudflare's speed test endpoints.
pub const CLOUDFLARE_CONSENT_VERSION: u32 = 1;

/// Cloudflare's speed test endpoints (ADR 027 §1). `__down` refuses bodies of 100 MB with 403;
/// 25 MB bodies are asked for again and again. The results are never sent back to Cloudflare.
pub const CLOUDFLARE_DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=25000000";
pub const CLOUDFLARE_UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";

pub const MB: u64 = 1_000_000;
/// M-Lab's limits per client and day (its developer guidance and acceptable use policy):
/// automated tests, and all tests.
pub const MLAB_AUTOMATED_PER_DAY: u32 = 4;
pub const MLAB_PER_DAY: u32 = 40;
/// Limits the settings accept, in MB.
pub const PER_TEST_MB: (u32, u32) = (10, 5_000);
pub const DAILY_MB: (u32, u32) = (10, 50_000);

/// Which server runs the test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ServerChoice {
    /// M-Lab's nearest ndt7 server (Locate API v2). Results are published.
    Mlab,
    /// Cloudflare's public speed test endpoints over HTTPS (`speed.cloudflare.com`). The test
    /// sends Cloudflare nothing but the transfers: no results.
    Cloudflare,
    /// An ndt7 server of the user's own (`ws://` or `wss://` base URL).
    Ndt7 { url: String },
    /// An HTTP(S) server of the user's own.
    Http {
        download_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upload_url: Option<String>,
        #[serde(default = "default_streams")]
        streams: u8,
    },
}

fn default_streams() -> u8 {
    DEFAULT_STREAMS
}

impl ServerChoice {
    pub fn kind(&self) -> ServerKind {
        match self {
            ServerChoice::Mlab => ServerKind::Mlab,
            ServerChoice::Cloudflare => ServerKind::Cloudflare,
            ServerChoice::Ndt7 { .. } | ServerChoice::Http { .. } => ServerKind::Own,
        }
    }

    /// Checks the URLs. The error names the field.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            ServerChoice::Mlab | ServerChoice::Cloudflare => Ok(()),
            ServerChoice::Ndt7 { url } => Ndt7Server::custom(url).map(|_| ()).ok_or("url"),
            ServerChoice::Http {
                download_url,
                upload_url,
                streams,
            } => HttpServer {
                download_url: download_url.clone(),
                upload_url: upload_url.clone(),
                streams: *streams,
            }
            .validate(),
        }
    }
}

/// Whose consent a server needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ServerKind {
    Mlab,
    Cloudflare,
    Own,
}

/// A consent given: which text, and when (Unix milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentRecord {
    pub version: u32,
    pub at: i64,
}

/// The consents given (stored in `kv`, [`CONSENT_KEY`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Consent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlab: Option<ConsentRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<ConsentRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare: Option<ConsentRecord>,
}

impl Consent {
    /// Whether the current text was accepted for `kind`.
    pub fn given(&self, kind: ServerKind) -> bool {
        match kind {
            ServerKind::Mlab => self.mlab.is_some_and(|c| c.version >= MLAB_CONSENT_VERSION),
            ServerKind::Own => self.own.is_some_and(|c| c.version >= OWN_CONSENT_VERSION),
            ServerKind::Cloudflare => self
                .cloudflare
                .is_some_and(|c| c.version >= CLOUDFLARE_CONSENT_VERSION),
        }
    }

    pub fn current_version(kind: ServerKind) -> u32 {
        match kind {
            ServerKind::Mlab => MLAB_CONSENT_VERSION,
            ServerKind::Own => OWN_CONSENT_VERSION,
            ServerKind::Cloudflare => CLOUDFLARE_CONSENT_VERSION,
        }
    }

    pub fn set(&mut self, kind: ServerKind, record: Option<ConsentRecord>) {
        match kind {
            ServerKind::Mlab => self.mlab = record,
            ServerKind::Own => self.own = record,
            ServerKind::Cloudflare => self.cloudflare = record,
        }
    }
}

/// `kv` keys.
pub const CONSENT_KEY: &str = "speed.consent";
pub const SETTINGS_KEY: &str = "speed.settings";

/// The speed test's settings (Settings tab; stored in `kv`, [`SETTINGS_KEY`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SpeedSettings {
    pub server: ServerChoice,
    /// Each test stops after this much data, download and upload together.
    pub max_mb_per_test: u32,
    /// All tests of a day together (local midnight to midnight).
    pub daily_limit_mb: u32,
    /// Where latency under load is measured (an address or host name); the default is a public
    /// resolver that answers ping.
    pub latency_target: String,
}

impl Default for SpeedSettings {
    fn default() -> Self {
        SpeedSettings {
            // Cloudflare publishes nothing and needs no setup; M-Lab publishes the client's
            // address with every result (ADR 027 §1).
            server: ServerChoice::Cloudflare,
            max_mb_per_test: 500,
            daily_limit_mb: 2_000,
            latency_target: "1.1.1.1".into(),
        }
    }
}

impl SpeedSettings {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.server.validate()?;
        if !(PER_TEST_MB.0..=PER_TEST_MB.1).contains(&self.max_mb_per_test) {
            return Err("maxMbPerTest");
        }
        if !(DAILY_MB.0..=DAILY_MB.1).contains(&self.daily_limit_mb) {
            return Err("dailyLimitMb");
        }
        let target = self.latency_target.trim();
        if target.parse::<std::net::IpAddr>().is_err()
            && !crate::monitor::config::is_host_name(target)
        {
            return Err("latencyTarget");
        }
        Ok(())
    }

    /// Reads stored settings; unreadable or invalid ones fall back to the defaults.
    pub fn from_json(json: Option<&str>) -> SpeedSettings {
        json.and_then(|j| serde_json::from_str::<SpeedSettings>(j).ok())
            .filter(|s| s.validate().is_ok())
            .unwrap_or_default()
    }
}

/// The start of the local day that contains `now` (Unix milliseconds): the daily data limit runs
/// from local midnight.
pub fn local_day_start(now: i64) -> i64 {
    use chrono::{Local, TimeZone};
    let Some(time) = Local.timestamp_millis_opt(now).single() else {
        return now - now.rem_euclid(86_400_000);
    };
    time.date_naive()
        .and_hms_opt(0, 0, 0)
        .and_then(|midnight| Local.from_local_datetime(&midnight).earliest())
        .map_or(now - now.rem_euclid(86_400_000), |m| m.timestamp_millis())
}

/// Who asked for the test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Origin {
    /// The user, from the Tools tab.
    Manual,
    /// A speed or bufferbloat monitor.
    Monitor,
}

/// Everything [`check`] looks at.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub server: ServerKind,
    pub origin: Origin,
    pub consent: &'a Consent,
    /// `None`: unknown (treated as not metered, as the scheduler does; ADR 019).
    pub metered: Option<bool>,
    /// The user confirmed this one manual test on a metered connection.
    pub allow_metered: bool,
    pub settings: &'a SpeedSettings,
    /// Bytes all tests used today.
    pub used_today: u64,
    /// M-Lab tests today: by monitors, and in all.
    pub mlab_today: MlabCount,
}

/// M-Lab tests run since local midnight.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MlabCount {
    pub automated: u32,
    pub all: u32,
}

/// Why a test may not start. Codes are for the UI (`speed-<code>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "kebab-case")]
pub enum Refusal {
    /// The user has not accepted the consent for this kind of server.
    ConsentRequired { server: ServerKind },
    /// The connection is metered and the user did not confirm this test.
    Metered,
    /// Today's data limit is used up.
    DataLimit { used: u64, limit: u64 },
    /// M-Lab's tests for today are used up (4 automated, 40 in all).
    MlabLimit { done: u32, limit: u32 },
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::ConsentRequired { .. } => "speed-consent-required",
            Refusal::Metered => "speed-metered",
            Refusal::DataLimit { .. } => "speed-data-limit",
            Refusal::MlabLimit { .. } => "speed-mlab-limit",
        }
    }
}

/// A test that may start, and how much data it may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowed {
    pub max_bytes: u64,
}

/// Decides whether a test may start. Order: consent, metered, M-Lab's daily limits, data.
pub fn check(r: &Request<'_>) -> Result<Allowed, Refusal> {
    if !r.consent.given(r.server) {
        return Err(Refusal::ConsentRequired { server: r.server });
    }
    if r.metered == Some(true) && !(r.origin == Origin::Manual && r.allow_metered) {
        return Err(Refusal::Metered);
    }
    if r.server == ServerKind::Mlab {
        let m = r.mlab_today;
        if r.origin == Origin::Monitor && m.automated >= MLAB_AUTOMATED_PER_DAY {
            return Err(Refusal::MlabLimit {
                done: m.automated,
                limit: MLAB_AUTOMATED_PER_DAY,
            });
        }
        if m.all >= MLAB_PER_DAY {
            return Err(Refusal::MlabLimit {
                done: m.all,
                limit: MLAB_PER_DAY,
            });
        }
    }
    let limit = u64::from(r.settings.daily_limit_mb) * MB;
    let left = limit.saturating_sub(r.used_today);
    // Less than 1 % of a test left: not worth a test whose rate would mean nothing.
    if left < MB.max(u64::from(r.settings.max_mb_per_test) * MB / 100) {
        return Err(Refusal::DataLimit {
            used: r.used_today,
            limit,
        });
    }
    Ok(Allowed {
        max_bytes: left.min(u64::from(r.settings.max_mb_per_test) * MB),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request<'a>(consent: &'a Consent, settings: &'a SpeedSettings) -> Request<'a> {
        Request {
            server: ServerKind::Mlab,
            origin: Origin::Manual,
            consent,
            metered: Some(false),
            allow_metered: false,
            settings,
            used_today: 0,
            mlab_today: MlabCount::default(),
        }
    }

    fn given(version: u32) -> Option<ConsentRecord> {
        Some(ConsentRecord { version, at: 1 })
    }

    #[test]
    fn no_test_starts_without_the_consent_of_its_server() {
        let settings = SpeedSettings::default();
        let none = Consent::default();
        assert_eq!(
            check(&request(&none, &settings)),
            Err(Refusal::ConsentRequired {
                server: ServerKind::Mlab
            })
        );
        // Consent for an own server does not cover M-Lab, nor the reverse.
        let own_only = Consent {
            mlab: None,
            own: given(OWN_CONSENT_VERSION),
            cloudflare: None,
        };
        assert!(check(&request(&own_only, &settings)).is_err());
        let r = Request {
            server: ServerKind::Own,
            ..request(&own_only, &settings)
        };
        assert!(check(&r).is_ok());
        // An older text asks again.
        let old = Consent {
            mlab: given(MLAB_CONSENT_VERSION - 1),
            own: None,
            cloudflare: None,
        };
        assert!(check(&request(&old, &settings)).is_err());
        // Monitors need it too.
        let r = Request {
            origin: Origin::Monitor,
            ..request(&none, &settings)
        };
        assert!(!r.consent.given(ServerKind::Mlab));
        assert!(check(&r).is_err());
    }

    #[test]
    fn cloudflare_needs_its_own_consent() {
        let settings = SpeedSettings {
            server: ServerChoice::Cloudflare,
            ..SpeedSettings::default()
        };
        let others = Consent {
            mlab: given(MLAB_CONSENT_VERSION),
            own: given(OWN_CONSENT_VERSION),
            cloudflare: None,
        };
        let r = Request {
            server: settings.server.kind(),
            ..request(&others, &settings)
        };
        assert_eq!(
            check(&r),
            Err(Refusal::ConsentRequired {
                server: ServerKind::Cloudflare
            })
        );
        let with = Consent {
            cloudflare: given(CLOUDFLARE_CONSENT_VERSION),
            ..others
        };
        let r = Request {
            consent: &with,
            ..r
        };
        assert!(check(&r).is_ok());
        // M-Lab's daily counts are not Cloudflare's.
        let busy = Request {
            mlab_today: MlabCount {
                automated: 9,
                all: 99,
            },
            ..r
        };
        assert!(check(&busy).is_ok());
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn a_metered_connection_disables_the_test_by_default() {
        let settings = SpeedSettings::default();
        let consent = Consent {
            mlab: given(MLAB_CONSENT_VERSION),
            own: None,
            cloudflare: None,
        };
        let metered = Request {
            metered: Some(true),
            ..request(&consent, &settings)
        };
        assert_eq!(check(&metered), Err(Refusal::Metered));
        // The user confirms this one test.
        let confirmed = Request {
            allow_metered: true,
            ..metered
        };
        assert!(check(&confirmed).is_ok());
        // A monitor never runs on a metered connection, confirmed or not.
        let monitor = Request {
            origin: Origin::Monitor,
            ..confirmed
        };
        assert_eq!(check(&monitor), Err(Refusal::Metered));
        // Unknown counts as not metered (ADR 019).
        let unknown = Request {
            metered: None,
            ..request(&consent, &settings)
        };
        assert!(check(&unknown).is_ok());
        // Consent comes first.
        let none = Consent::default();
        let r = Request {
            metered: Some(true),
            ..request(&none, &settings)
        };
        assert!(matches!(check(&r), Err(Refusal::ConsentRequired { .. })));
    }

    #[test]
    fn data_limits_cap_each_test_and_the_day() {
        let settings = SpeedSettings {
            max_mb_per_test: 500,
            daily_limit_mb: 2_000,
            ..SpeedSettings::default()
        };
        let consent = Consent {
            mlab: given(1),
            own: None,
            cloudflare: None,
        };
        let r = request(&consent, &settings);
        assert_eq!(check(&r).unwrap().max_bytes, 500 * MB);
        let late = Request {
            used_today: 1_800 * MB,
            ..r
        };
        assert_eq!(check(&late).unwrap().max_bytes, 200 * MB);
        let spent = Request {
            used_today: 1_996 * MB,
            ..r
        };
        assert_eq!(
            check(&spent),
            Err(Refusal::DataLimit {
                used: 1_996 * MB,
                limit: 2_000 * MB
            })
        );
    }

    #[test]
    fn m_labs_daily_limits_hold_for_monitors_and_in_all() {
        let settings = SpeedSettings::default();
        let consent = Consent {
            mlab: given(MLAB_CONSENT_VERSION),
            own: given(OWN_CONSENT_VERSION),
            cloudflare: None,
        };
        let at = |origin, automated, all| Request {
            origin,
            mlab_today: MlabCount { automated, all },
            ..request(&consent, &settings)
        };
        assert!(check(&at(Origin::Monitor, 3, 10)).is_ok());
        assert_eq!(
            check(&at(Origin::Monitor, 4, 10)),
            Err(Refusal::MlabLimit { done: 4, limit: 4 })
        );
        // A manual test is not an automated one.
        assert!(check(&at(Origin::Manual, 4, 39)).is_ok());
        assert_eq!(
            check(&at(Origin::Manual, 4, 40)),
            Err(Refusal::MlabLimit {
                done: 40,
                limit: 40
            })
        );
        // An own server is not M-Lab's business.
        let own = Request {
            server: ServerKind::Own,
            ..at(Origin::Monitor, 9, 99)
        };
        assert!(check(&own).is_ok());
    }

    #[test]
    fn the_day_starts_at_local_midnight() {
        let now = 1_765_000_000_000;
        let start = local_day_start(now);
        assert!(start <= now && now - start < 86_400_000 + 3_600_000);
        assert_eq!(local_day_start(start), start);
    }

    #[test]
    fn settings_are_checked_and_fall_back_to_defaults() {
        assert!(SpeedSettings::default().validate().is_ok());
        assert_eq!(SpeedSettings::default().server, ServerChoice::Cloudflare);
        let bad = SpeedSettings {
            max_mb_per_test: 1,
            ..SpeedSettings::default()
        };
        assert_eq!(bad.validate(), Err("maxMbPerTest"));
        let bad = SpeedSettings {
            server: ServerChoice::Http {
                download_url: "ftp://example.com/".into(),
                upload_url: None,
                streams: 4,
            },
            ..SpeedSettings::default()
        };
        assert_eq!(bad.validate(), Err("downloadUrl"));
        assert_eq!(
            SpeedSettings::from_json(Some(&serde_json::to_string(&bad).unwrap())),
            SpeedSettings::default()
        );
        let json = r#"{"server":{"kind":"http","downloadUrl":"https://speed.example.com/big"},"maxMbPerTest":100}"#;
        let s = SpeedSettings::from_json(Some(json));
        assert_eq!(s.max_mb_per_test, 100);
        assert_eq!(s.daily_limit_mb, 2_000);
        assert_eq!(s.server.kind(), ServerKind::Own);
        assert_eq!(
            s.server,
            ServerChoice::Http {
                download_url: "https://speed.example.com/big".into(),
                upload_url: None,
                streams: DEFAULT_STREAMS
            }
        );
    }
}
