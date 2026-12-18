//! Updates (S25, ADR 028): the Tauri updater, driven from Rust only (the UI has no plugin
//! permissions, ADR 003).
//!
//! - **Channels:** stable reads `releases/latest/download/latest.json` (GitHub's latest release,
//!   never a prerelease); beta reads `beta.json` in the release `updates`, which the release
//!   workflow keeps at the newest published version, prerelease or not, then falls back to stable.
//! - **Signed:** the plugin checks every download against the public key in `tauri.conf.json`
//!   (`plugins.updater.pubkey`) and requires the signed version to match the announced one. A
//!   build without a key ("not configured") never contacts the update server.
//! - **User-controlled:** nothing is checked unless the user presses "Check now" or turns on the
//!   automatic check (off by default; at most once a day). The request carries no version, OS or
//!   identifier in its address; GitHub sees the IP address and a user agent, as for any download.
//! - **Installs:** macOS, Windows and the AppImage update themselves; `.deb` and `.rpm` installs
//!   only learn that an update exists (the package manager installs it).

use std::sync::Mutex;
use std::time::Duration;

use semver::Version;
use serde::{Deserialize, Serialize};
use tauri::utils::config::BundleType;
use tauri::{AppHandle, Manager, Runtime, Url};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::monitors::now_ms;
use crate::state::AppState;

/// The GitHub repository releases come from: the one place the update addresses depend on the
/// project's name. A rename changes it, and needs a release that still reads the old addresses
/// first (docs/RELEASING.md, "Renaming").
macro_rules! repository {
    () => {
        "marcinmela/lagtrail"
    };
}

pub const RELEASES_PAGE: &str = concat!("https://github.com/", repository!(), "/releases");
pub const STABLE_MANIFEST: &str = concat!(
    "https://github.com/",
    repository!(),
    "/releases/latest/download/latest.json"
);
pub const BETA_MANIFEST: &str = concat!(
    "https://github.com/",
    repository!(),
    "/releases/download/updates/beta.json"
);

const SETTINGS_KEY: &str = "updates.settings";
const LAST_CHECK_KEY: &str = "updates.last_check";

/// The automatic check runs at most this often.
pub const AUTO_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;
/// How often the background task looks at whether a check is due.
const AUTO_TICK: Duration = Duration::from_secs(60 * 60);
/// The first automatic check waits a little after start-up.
const AUTO_DELAY: Duration = Duration::from_secs(60);
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    #[default]
    Stable,
    Beta,
}

/// The user's update settings (`kv`, key `updates.settings`). Missing or unreadable: defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateSettings {
    pub channel: Channel,
    /// Off by default: the app contacts no update server unless the user asks (ADR 028).
    pub auto_check: bool,
}

impl UpdateSettings {
    pub fn from_json(text: Option<&str>) -> Self {
        text.and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or_default()
    }
}

/// The outcome of the last check, manual or automatic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastCheck {
    pub at_ms: i64,
    /// The version found, if any.
    pub available: Option<String>,
    /// Why the check failed (technical, untranslated).
    pub error: Option<String>,
}

/// How this copy of the app can be updated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallKind {
    /// The updater downloads, verifies and installs (macOS `.app`, NSIS, MSI, AppImage).
    SelfUpdate,
    /// `.deb` / `.rpm`: the package manager installs updates; the app only tells.
    PackageManager,
    /// Not an installed bundle (a development build): the check works, installing does not.
    Unsupported,
}

pub fn install_kind(bundle: Option<BundleType>) -> InstallKind {
    match bundle {
        Some(BundleType::App | BundleType::Dmg | BundleType::Msi | BundleType::Nsis) => {
            InstallKind::SelfUpdate
        }
        Some(BundleType::AppImage) => InstallKind::SelfUpdate,
        Some(BundleType::Deb | BundleType::Rpm | BundleType::Pacman) => InstallKind::PackageManager,
        None => InstallKind::Unsupported,
    }
}

/// The manifests a channel reads, in order.
pub fn endpoints(channel: Channel) -> Vec<Url> {
    let url = |s: &str| Url::parse(s).expect("constant update URL");
    match channel {
        Channel::Stable => vec![url(STABLE_MANIFEST)],
        Channel::Beta => vec![url(BETA_MANIFEST), url(STABLE_MANIFEST)],
    }
}

/// Whether `remote` is an update for `current` on `channel`: newer, and on the stable channel
/// never a prerelease (whatever a manifest says).
pub fn accepts(channel: Channel, current: &Version, remote: &Version) -> bool {
    remote > current && (channel == Channel::Beta || remote.pre.is_empty())
}

/// A public key is configured (the owner fills it in before the first release; docs/RELEASING.md).
pub fn configured(pubkey: &str) -> bool {
    !pubkey.trim().is_empty()
}

/// Whether the automatic check is due.
pub fn due(settings: &UpdateSettings, last: Option<&LastCheck>, now: i64) -> bool {
    settings.auto_check && last.is_none_or(|l| now - l.at_ms >= AUTO_INTERVAL_MS || now < l.at_ms)
}

/// The update found by the last check, kept for "Download and install", and whether one was
/// installed (a restart finishes it).
#[derive(Default)]
pub struct Pending {
    update: Mutex<Option<Update>>,
    installed: Mutex<Option<String>>,
}

impl Pending {
    pub fn version(&self) -> Option<String> {
        self.update.lock().ok()?.as_ref().map(|u| u.version.clone())
    }
    pub fn installed(&self) -> Option<String> {
        self.installed.lock().ok()?.clone()
    }
}

/// What the UI shows of a found update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    /// RFC 3339, when the manifest has it.
    pub date: Option<String>,
    /// The release page (the manifest's notes).
    pub notes: Option<String>,
}

fn info(update: &Update) -> UpdateInfo {
    UpdateInfo {
        version: update.version.clone(),
        date: update.date.and_then(|d| {
            d.format(&time::format_description::well_known::Rfc3339)
                .ok()
        }),
        notes: update.body.clone(),
    }
}

pub fn read_settings(store: &lagtrail_store::Store) -> UpdateSettings {
    UpdateSettings::from_json(store.kv_get(SETTINGS_KEY).ok().flatten().as_deref())
}

pub fn write_settings(
    store: &lagtrail_store::Store,
    settings: &UpdateSettings,
) -> lagtrail_store::Result<()> {
    store.kv_set(
        SETTINGS_KEY,
        &serde_json::to_string(settings).expect("settings serialize"),
    )
}

pub fn read_last_check(store: &lagtrail_store::Store) -> Option<LastCheck> {
    store
        .kv_get(LAST_CHECK_KEY)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
}

fn write_last_check(store: &lagtrail_store::Store, last: &LastCheck) {
    let text = serde_json::to_string(last).expect("last check serializes");
    if let Err(e) = store.kv_set(LAST_CHECK_KEY, &text) {
        eprintln!("updates: {e}");
    }
}

/// The public key from `tauri.conf.json` (empty: not configured).
pub fn pubkey<R: Runtime>(app: &AppHandle<R>) -> String {
    app.config()
        .plugins
        .0
        .get("updater")
        .and_then(|c| c.get("pubkey"))
        .and_then(|k| k.as_str())
        .unwrap_or_default()
        .to_owned()
}

/// The plugin, registered by `main`.
pub fn plugin<R: Runtime>() -> tauri::plugin::TauriPlugin<R, tauri_plugin_updater::Config> {
    tauri_plugin_updater::Builder::new().build()
}

#[derive(Debug)]
pub enum CheckError {
    NotConfigured,
    Failed(String),
}

/// Asks the channel's manifests for an update; records the outcome and keeps a found update.
pub async fn check<R: Runtime>(app: &AppHandle<R>) -> Result<Option<UpdateInfo>, CheckError> {
    if !configured(&pubkey(app)) {
        return Err(CheckError::NotConfigured);
    }
    let state = app.state::<AppState>();
    let settings = read_settings(&state.db.lock());
    let result = check_endpoints(app, settings.channel, endpoints(settings.channel)).await;
    let last = LastCheck {
        at_ms: now_ms(),
        available: result
            .as_ref()
            .ok()
            .and_then(|u| u.as_ref())
            .map(|u| u.version.clone()),
        error: result.as_ref().err().cloned(),
    };
    write_last_check(&state.db.lock(), &last);
    let update = result.map_err(CheckError::Failed)?;
    let found = update.as_ref().map(info);
    if let Ok(mut pending) = app.state::<Pending>().update.lock() {
        *pending = update;
    }
    Ok(found)
}

/// The plugin's check against `endpoints` with the channel's rule.
pub async fn check_endpoints<R: Runtime>(
    app: &AppHandle<R>,
    channel: Channel,
    endpoints: Vec<Url>,
) -> Result<Option<Update>, String> {
    let updater = app
        .updater_builder()
        .endpoints(endpoints)
        .map_err(|e| e.to_string())?
        .timeout(CHECK_TIMEOUT)
        .version_comparator(move |current, remote| accepts(channel, &current, &remote.version))
        .build()
        .map_err(|e| e.to_string())?;
    updater.check().await.map_err(|e| e.to_string())
}

#[derive(Debug)]
pub enum InstallError {
    NothingPending,
    Unsupported,
    Failed(String),
}

/// Downloads, verifies and installs the update the last check found. On Windows the installer
/// closes the app; elsewhere a restart finishes it.
pub async fn install<R: Runtime>(app: &AppHandle<R>) -> Result<String, InstallError> {
    if install_kind(tauri::utils::platform::bundle_type()) != InstallKind::SelfUpdate {
        return Err(InstallError::Unsupported);
    }
    let update = app
        .state::<Pending>()
        .update
        .lock()
        .ok()
        .and_then(|p| p.clone())
        .ok_or(InstallError::NothingPending)?;
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| InstallError::Failed(e.to_string()))?;
    let pending = app.state::<Pending>();
    if let Ok(mut p) = pending.update.lock() {
        *p = None;
    }
    if let Ok(mut i) = pending.installed.lock() {
        *i = Some(update.version.clone());
    }
    Ok(update.version)
}

/// Starts the automatic check (when the user turned it on): a minute after start-up, then at
/// most once a day while the app runs. A found update shows a system notification.
pub fn setup<R: Runtime>(app: &AppHandle<R>) {
    app.manage(Pending::default());
    if !configured(&pubkey(app)) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(AUTO_DELAY).await;
        let mut notified: Option<String> = None;
        loop {
            let (settings, last) = {
                let state = app.state::<AppState>();
                let db = state.db.lock();
                (read_settings(&db), read_last_check(&db))
            };
            if due(&settings, last.as_ref(), now_ms()) {
                match check(&app).await {
                    Ok(Some(found)) if notified.as_deref() != Some(&found.version) => {
                        notify(&app, &found.version);
                        notified = Some(found.version);
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("updates: automatic check: {e:?}"),
                }
            }
            tokio::time::sleep(AUTO_TICK).await;
        }
    });
}

fn notify<R: Runtime>(app: &AppHandle<R>, version: &str) {
    let l10n = app.state::<AppState>().localizer();
    let mut args = lagtrail_i18n::FluentArgs::new();
    args.set("version", version.to_owned());
    let title = l10n.format("settings-updates-notification-title", Some(&args));
    let body = l10n.format("settings-updates-notification-body", Some(&args));
    crate::monitors::notify::show_with_id(app, format!("lagtrail-update-{version}"), title, body);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn the_stable_channel_never_offers_a_prerelease() {
        let current = v("1.0.0");
        assert!(accepts(Channel::Stable, &current, &v("1.0.1")));
        assert!(!accepts(Channel::Stable, &current, &v("1.1.0-beta.1")));
        assert!(!accepts(Channel::Stable, &current, &v("1.0.0")));
        assert!(!accepts(Channel::Stable, &current, &v("0.9.0")));
        // A beta user who switched back to stable waits for the next stable version.
        assert!(!accepts(Channel::Stable, &v("1.1.0-beta.1"), &v("1.0.5")));
        assert!(accepts(Channel::Stable, &v("1.1.0-beta.1"), &v("1.1.0")));
    }

    #[test]
    fn the_beta_channel_offers_any_newer_version() {
        let current = v("1.0.0");
        assert!(accepts(Channel::Beta, &current, &v("1.1.0-beta.1")));
        assert!(accepts(
            Channel::Beta,
            &v("1.1.0-beta.1"),
            &v("1.1.0-beta.2")
        ));
        assert!(accepts(Channel::Beta, &v("1.1.0-beta.2"), &v("1.1.0")));
        assert!(!accepts(Channel::Beta, &v("1.1.0"), &v("1.1.0-beta.2")));
        // Never a downgrade.
        assert!(!accepts(Channel::Beta, &current, &v("0.9.0")));
    }

    #[test]
    fn channels_read_their_manifests_in_order() {
        let s = |c| endpoints(c).iter().map(Url::to_string).collect::<Vec<_>>();
        assert_eq!(s(Channel::Stable), [STABLE_MANIFEST]);
        assert_eq!(s(Channel::Beta), [BETA_MANIFEST, STABLE_MANIFEST]);
        // The addresses say nothing about this copy of the app (no {{target}}, version, arch).
        for url in s(Channel::Beta) {
            assert!(
                url.starts_with("https://github.com/") && !url.contains("{{"),
                "{url}"
            );
        }
    }

    #[test]
    fn settings_default_to_stable_without_automatic_checks() {
        assert_eq!(
            UpdateSettings::from_json(None),
            UpdateSettings {
                channel: Channel::Stable,
                auto_check: false
            }
        );
        assert_eq!(
            UpdateSettings::from_json(Some("not json")),
            UpdateSettings::default()
        );
        assert_eq!(
            UpdateSettings::from_json(Some(r#"{"channel":"beta"}"#)),
            UpdateSettings {
                channel: Channel::Beta,
                auto_check: false
            }
        );
        let s = UpdateSettings {
            channel: Channel::Beta,
            auto_check: true,
        };
        assert_eq!(
            UpdateSettings::from_json(Some(&serde_json::to_string(&s).unwrap())),
            s
        );
    }

    #[test]
    fn settings_and_the_last_check_are_kept_in_the_store() {
        let store = lagtrail_store::Store::open_in_memory().unwrap();
        assert_eq!(read_settings(&store), UpdateSettings::default());
        assert_eq!(read_last_check(&store), None);
        let s = UpdateSettings {
            channel: Channel::Beta,
            auto_check: true,
        };
        write_settings(&store, &s).unwrap();
        assert_eq!(read_settings(&store), s);
        let last = LastCheck {
            at_ms: 5,
            available: Some("1.2.0".into()),
            error: None,
        };
        write_last_check(&store, &last);
        assert_eq!(read_last_check(&store), Some(last));
    }

    #[test]
    fn the_automatic_check_runs_once_a_day_and_only_when_turned_on() {
        let on = UpdateSettings {
            channel: Channel::Stable,
            auto_check: true,
        };
        let at = |at_ms| LastCheck {
            at_ms,
            available: None,
            error: None,
        };
        assert!(!due(&UpdateSettings::default(), None, 0));
        assert!(due(&on, None, 0));
        assert!(!due(&on, Some(&at(1_000)), 1_000 + AUTO_INTERVAL_MS - 1));
        assert!(due(&on, Some(&at(1_000)), 1_000 + AUTO_INTERVAL_MS));
        // A clock set back does not stop the check for a day.
        assert!(due(&on, Some(&at(10 * AUTO_INTERVAL_MS)), AUTO_INTERVAL_MS));
    }

    #[test]
    fn deb_and_rpm_installs_leave_updates_to_the_package_manager() {
        assert_eq!(install_kind(Some(BundleType::App)), InstallKind::SelfUpdate);
        assert_eq!(
            install_kind(Some(BundleType::Nsis)),
            InstallKind::SelfUpdate
        );
        assert_eq!(install_kind(Some(BundleType::Msi)), InstallKind::SelfUpdate);
        assert_eq!(
            install_kind(Some(BundleType::AppImage)),
            InstallKind::SelfUpdate
        );
        assert_eq!(
            install_kind(Some(BundleType::Deb)),
            InstallKind::PackageManager
        );
        assert_eq!(
            install_kind(Some(BundleType::Rpm)),
            InstallKind::PackageManager
        );
        assert_eq!(install_kind(None), InstallKind::Unsupported);
    }

    #[test]
    fn the_committed_config_has_the_updater_block() {
        // The plugin needs `plugins.updater.pubkey` (no default) and must require signed versions.
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let updater = &conf["plugins"]["updater"];
        assert!(updater["pubkey"].is_string(), "{updater}");
        assert_eq!(updater["requireSignedVersion"], true);
        assert!(
            updater.get("endpoints").is_none(),
            "endpoints come from the channel"
        );
        assert!(updater.get("dangerousInsecureTransportProtocol").is_none());
        assert!(
            conf["bundle"].get("createUpdaterArtifacts").is_none(),
            "set by release.yml"
        );
    }

    /// Serves `body` once per connection on a loopback port; returns the manifest's address.
    async fn serve(body: String, status: &'static str) -> Url {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let reply = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        Url::parse(&format!("http://{addr}/latest.json")).unwrap()
    }

    fn app(version: &str) -> tauri::App<tauri::test::MockRuntime> {
        let mut context = tauri::test::mock_context(tauri::test::noop_assets());
        context.config_mut().version = Some(version.to_owned());
        context.package_info_mut().version = v(version);
        context.config_mut().plugins.0.insert(
            "updater".into(),
            serde_json::json!({ "pubkey": "", "requireSignedVersion": true }),
        );
        tauri::test::mock_builder()
            .plugin(plugin())
            .build(context)
            .unwrap()
    }

    /// The manifest `cargo xtask release manifest` writes (its tests compare it to this file).
    fn fixture() -> String {
        include_str!("../../../fixtures/updater/latest.json").to_owned()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_plugin_reads_the_release_manifest_per_channel() {
        let url = serve(fixture(), "200 OK").await;
        // The fixture announces 1.3.0-beta.1: a beta user on 1.2.0 gets it, a stable user not.
        let beta = app("1.2.0");
        let found = check_endpoints(beta.handle(), Channel::Beta, vec![url.clone()])
            .await
            .unwrap()
            .expect("an update on the beta channel");
        assert_eq!(found.version, "1.3.0-beta.1");
        assert!(
            found
                .download_url
                .as_str()
                .ends_with(match std::env::consts::OS {
                    "macos" => "_universal.app.tar.gz",
                    "windows" => "_x64-setup.exe",
                    _ => "_amd64.AppImage",
                })
        );
        assert!(!found.signature.is_empty());
        assert_eq!(
            info(&found).notes.as_deref(),
            Some("https://github.com/example/lagtrail/releases/tag/v1.3.0-beta.1")
        );
        assert_eq!(info(&found).date.as_deref(), Some("2026-12-18T10:00:00Z"));

        let stable = app("1.2.0");
        let none = check_endpoints(stable.handle(), Channel::Stable, vec![url.clone()]).await;
        assert!(none.unwrap().is_none());
        let current = app("1.3.0-beta.1");
        let none = check_endpoints(current.handle(), Channel::Beta, vec![url]).await;
        assert!(none.unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_beta_channel_falls_back_to_stable_and_errors_are_reported() {
        let missing = serve("Not Found".into(), "404 Not Found").await;
        let manifest = serve(fixture(), "200 OK").await;
        let app = app("1.2.0");
        let found = check_endpoints(app.handle(), Channel::Beta, vec![missing.clone(), manifest])
            .await
            .unwrap();
        assert_eq!(found.unwrap().version, "1.3.0-beta.1");
        assert!(
            check_endpoints(app.handle(), Channel::Beta, vec![missing])
                .await
                .is_err()
        );
    }

    #[test]
    fn an_unconfigured_build_has_no_key() {
        assert!(!configured(""));
        assert!(!configured("  \n"));
        assert!(configured(
            "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk="
        ));
        let app = app("1.2.0");
        assert_eq!(pubkey(app.handle()), "");
        // The committed config is unconfigured until the owner adds the key (docs/RELEASING.md).
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let committed = conf["plugins"]["updater"]["pubkey"].as_str().unwrap();
        assert!(
            committed.is_empty() || committed.len() > 40,
            "placeholder or a real key"
        );
    }
}
