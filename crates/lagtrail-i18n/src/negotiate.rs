//! Picking a language from the system locales.

use unic_langid::LanguageIdentifier;

/// True for a well-formed BCP 47 language identifier such as `de`, `pt-BR`, `en-XA`.
pub fn is_valid_code(code: &str) -> bool {
    !code.is_empty()
        && code.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && code.parse::<LanguageIdentifier>().is_ok()
}

/// Chooses the first of `requested` (most preferred first, e.g. the system locales)
/// that matches one of `available`; otherwise returns `default`.
///
/// For each requested locale an exact match wins, then a match on the language
/// alone (`pl-PL` → `pl`, `pt` → `pt-BR`).
pub fn negotiate(requested: &[String], available: &[&str], default: &str) -> String {
    let available: Vec<(&str, Option<LanguageIdentifier>)> = available
        .iter()
        .map(|code| (*code, code.parse::<LanguageIdentifier>().ok()))
        .collect();

    for wanted in requested {
        // POSIX locales look like `pl_PL.UTF-8`.
        let cleaned = wanted
            .split('.')
            .next()
            .unwrap_or_default()
            .replace('_', "-");
        let Ok(wanted_id) = cleaned.parse::<LanguageIdentifier>() else {
            continue;
        };
        if let Some((code, _)) = available
            .iter()
            .find(|(_, id)| id.as_ref() == Some(&wanted_id))
        {
            return (*code).to_owned();
        }
        if let Some((code, _)) = available.iter().find(|(_, id)| {
            id.as_ref()
                .is_some_and(|id| id.language == wanted_id.language && id.region.is_none())
        }) {
            return (*code).to_owned();
        }
        if let Some((code, _)) = available.iter().find(|(_, id)| {
            id.as_ref()
                .is_some_and(|id| id.language == wanted_id.language)
        }) {
            return (*code).to_owned();
        }
    }
    default.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn exact_and_language_matches() {
        let available = ["en", "pl", "pt-BR"];
        assert_eq!(negotiate(&s(&["pl-PL"]), &available, "en"), "pl");
        assert_eq!(negotiate(&s(&["pl"]), &available, "en"), "pl");
        assert_eq!(negotiate(&s(&["pt"]), &available, "en"), "pt-BR");
        assert_eq!(negotiate(&s(&["pt-BR"]), &available, "en"), "pt-BR");
        assert_eq!(negotiate(&s(&["en-GB"]), &available, "en"), "en");
    }

    #[test]
    fn falls_back_to_default() {
        assert_eq!(negotiate(&s(&["fr-FR", "ja"]), &["en", "pl"], "en"), "en");
        assert_eq!(negotiate(&[], &["en", "pl"], "en"), "en");
        assert_eq!(negotiate(&s(&["", "C"]), &["en", "pl"], "en"), "en");
    }

    #[test]
    fn respects_preference_order_and_posix_names() {
        assert_eq!(
            negotiate(&s(&["fr", "pl_PL.UTF-8", "en"]), &["en", "pl"], "en"),
            "pl"
        );
    }

    #[test]
    fn validates_codes() {
        assert!(is_valid_code("de"));
        assert!(is_valid_code("pt-BR"));
        assert!(is_valid_code("en-XA"));
        assert!(!is_valid_code(""));
        assert!(!is_valid_code("../etc"));
        assert!(!is_valid_code("de de"));
        assert!(!is_valid_code("toolonglanguage"));
    }
}
