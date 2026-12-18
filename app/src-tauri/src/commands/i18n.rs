//! Translations for the UI: built-in languages plus packs from `translations/`.

use std::path::PathBuf;
use std::sync::OnceLock;

use lagtrail_i18n::{Catalog, PackIssue, TRANSLATIONS_DIR_NAME, negotiate};
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime};

/// Everything the UI needs to localize itself.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct I18nCatalog {
    #[serde(flatten)]
    catalog: Catalog,
    system_locales: Vec<String>,
    system_language: String,
    translations_dir: Option<String>,
    pack_issues: Vec<PackIssue>,
}

/// The languages built into the app (without packs).
pub fn builtin() -> &'static Catalog {
    static BUILTIN: OnceLock<Catalog> = OnceLock::new();
    BUILTIN.get_or_init(|| Catalog::builtin().expect("embedded languages.toml is valid"))
}

fn translations_dir<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|dir| dir.join(TRANSLATIONS_DIR_NAME))
}

/// Creates the `translations/` folder at startup so users can find it.
pub fn prepare_translations_dir<R: Runtime>(app: &AppHandle<R>) {
    if let Some(dir) = translations_dir(app) {
        let _ = std::fs::create_dir_all(dir);
    }
}

/// Built-in languages merged with translation packs. Reads the packs again on every
/// call, so new packs work after "Reload translations" without a rebuild or restart.
#[tauri::command]
pub async fn i18n_catalog(app: AppHandle) -> Result<I18nCatalog, String> {
    let mut catalog = builtin().clone();
    let dir = translations_dir(&app);
    let pack_issues = dir
        .as_deref()
        .map(|dir| catalog.merge_packs(dir))
        .unwrap_or_default();

    let system_locales: Vec<String> = sys_locale::get_locales().collect();
    let system_language = negotiate(&system_locales, &catalog.codes(), &catalog.default_language);

    Ok(I18nCatalog {
        catalog,
        system_locales,
        system_language,
        translations_dir: dir.map(|d| d.display().to_string()),
        pack_issues,
    })
}
