//! Commands of the Settings tab (`app/ui/src/tabs/settings/`): the speed test's server, data
//! limits and consents (S22, ADR 027).

use lagtrail_core::speed::policy::{DAILY_MB, MB, PER_TEST_MB};
use lagtrail_core::speed::{Consent, ServerKind, SpeedSettings};
use serde::Serialize;
use tauri::State;

use super::{CommandError, CommandResult};
use crate::monitors::now_ms;
use crate::speed;
use crate::state::AppState;

/// The speed test's settings and consents, as the Settings tab and the Tools tab read them.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedSettingsView {
    pub settings: SpeedSettings,
    pub consent: Consent,
    /// Whether each kind of server has the consent of the current text.
    pub mlab_consent: bool,
    pub own_consent: bool,
    pub cloudflare_consent: bool,
    pub used_today_bytes: u64,
    pub daily_limit_bytes: u64,
    /// Limits the settings accept, MB.
    pub per_test_mb: (u32, u32),
    pub daily_mb: (u32, u32),
    /// The connection is metered now (`None`: unknown; Linux and Windows check it in S23/S24).
    pub metered: Option<bool>,
}

fn view(store: &lagtrail_store::Store) -> SpeedSettingsView {
    let settings = speed::read_settings(store);
    let consent = speed::read_consent(store);
    SpeedSettingsView {
        daily_limit_bytes: u64::from(settings.daily_limit_mb) * MB,
        settings,
        mlab_consent: consent.given(ServerKind::Mlab),
        own_consent: consent.given(ServerKind::Own),
        cloudflare_consent: consent.given(ServerKind::Cloudflare),
        consent,
        used_today_bytes: speed::used_today(store, now_ms()),
        per_test_mb: PER_TEST_MB,
        daily_mb: DAILY_MB,
        metered: lagtrail_platform::local::metered::read(None),
    }
}

async fn on_store<T: Send + 'static>(
    state: &AppState,
    f: impl FnOnce(&lagtrail_store::Store) -> CommandResult<T> + Send + 'static,
) -> CommandResult<T> {
    let db = state.db.clone();
    tauri::async_runtime::spawn_blocking(move || f(&db.lock()))
        .await
        .map_err(|e| CommandError::with_detail("storage-failed", e))?
}

/// The speed test's settings and consents.
#[tauri::command]
pub async fn settings_speed(state: State<'_, AppState>) -> CommandResult<SpeedSettingsView> {
    on_store(&state, |store| Ok(view(store))).await
}

/// Saves the speed test's settings. Fails with `settings-invalid` (the detail names the field).
#[tauri::command]
pub async fn settings_speed_save(
    state: State<'_, AppState>,
    settings: SpeedSettings,
) -> CommandResult<SpeedSettingsView> {
    settings
        .validate()
        .map_err(|field| CommandError::with_detail("settings-invalid", field))?;
    on_store(&state, move |store| {
        speed::write_settings(store, &settings)
            .map_err(|e| CommandError::with_detail("storage-failed", e))?;
        Ok(view(store))
    })
    .await
}

/// Gives or withdraws the consent for a kind of server (`mlab` or `own`), for the current text.
#[tauri::command]
pub async fn settings_speed_consent(
    state: State<'_, AppState>,
    server: ServerKind,
    given: bool,
) -> CommandResult<SpeedSettingsView> {
    on_store(&state, move |store| {
        speed::set_consent(store, server, given, now_ms())
            .map_err(|e| CommandError::with_detail("storage-failed", e))?;
        Ok(view(store))
    })
    .await
}

/// Pages the consent links to. Only these open: the UI cannot open an arbitrary address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Link {
    MlabPrivacy,
    MlabAup,
    CloudflarePrivacy,
}

impl Link {
    pub fn url(self) -> &'static str {
        match self {
            Link::MlabPrivacy => "https://www.measurementlab.net/privacy/",
            Link::MlabAup => "https://www.measurementlab.net/aup/",
            Link::CloudflarePrivacy => "https://www.cloudflare.com/privacypolicy/",
        }
    }
}

/// Opens one of the speed test servers' policy pages (M-Lab, Cloudflare) in the system's browser.
#[tauri::command]
pub fn settings_open_link(link: Link) -> CommandResult<()> {
    open_url(link.url())
}

/// Opens a fixed address in the system's browser (never one the UI supplies).
pub(crate) fn open_url(url: &'static str) -> CommandResult<()> {
    #[cfg(target_os = "macos")]
    let spawned = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let spawned = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(windows)]
    let spawned = std::process::Command::new("explorer").arg(url).spawn();
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let spawned: std::io::Result<std::process::Child> =
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported));
    spawned
        .map(|_| ())
        .map_err(|e| CommandError::with_detail("check-failed", e))
}
