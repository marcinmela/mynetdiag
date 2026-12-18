//! Formatting messages in Rust, with fallback to the default language.

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource};
use unic_langid::LanguageIdentifier;

use crate::catalog::Catalog;

/// Formats messages for one language. `Send + Sync`, so it can live in app state.
pub struct Localizer {
    language: String,
    bundles: Vec<FluentBundle<FluentResource>>,
}

impl Localizer {
    /// Localizer for `code`, falling back along [`Catalog::fallback_chain`].
    /// Resources with syntax errors are loaded partially (valid entries only).
    pub fn new(catalog: &Catalog, code: &str) -> Self {
        let pseudo = catalog
            .language(code)
            .is_some_and(|language| language.pseudo_of.is_some());
        let bundles = catalog
            .fallback_chain(code)
            .iter()
            .filter_map(|chain_code| catalog.language(chain_code))
            .map(|language| {
                let langid: LanguageIdentifier = language.code.parse().unwrap_or_default();
                let mut bundle = FluentBundle::new_concurrent(vec![langid]);
                // Bidi isolation marks are only useful in right-to-left texts.
                bundle.set_use_isolating(language.dir == crate::Direction::Rtl);
                if pseudo {
                    bundle.set_transform(Some(crate::pseudolocalize));
                }
                for resource in &language.resources {
                    let parsed = FluentResource::try_new(resource.source.clone())
                        .unwrap_or_else(|(partial, _)| partial);
                    bundle.add_resource_overriding(parsed);
                }
                bundle
            })
            .collect();
        Self {
            language: code.to_owned(),
            bundles,
        }
    }

    /// The requested language code.
    pub fn language(&self) -> &str {
        &self.language
    }

    /// Formats message `id`; returns the id itself when no language has it.
    pub fn format(&self, id: &str, args: Option<&FluentArgs<'_>>) -> String {
        for bundle in &self.bundles {
            if let Some(pattern) = bundle.get_message(id).and_then(|m| m.value()) {
                let mut errors = Vec::new();
                return bundle
                    .format_pattern(pattern, args, &mut errors)
                    .into_owned();
            }
        }
        id.to_owned()
    }

    /// Formats attribute `attribute` of message `id` (for example a notice's `.body`); returns
    /// `id.attribute` when no language has it.
    pub fn format_attribute(
        &self,
        id: &str,
        attribute: &str,
        args: Option<&FluentArgs<'_>>,
    ) -> String {
        for bundle in &self.bundles {
            if let Some(attr) = bundle
                .get_message(id)
                .and_then(|m| m.get_attribute(attribute))
            {
                let mut errors = Vec::new();
                return bundle
                    .format_pattern(attr.value(), args, &mut errors)
                    .into_owned();
            }
        }
        format!("{id}.{attribute}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Catalog {
        Catalog::from_parts(
            "default = \"en\"\n\
             [[language]]\ncode = \"en\"\nname = \"English\"\n\
             [[language]]\ncode = \"pl\"\nname = \"Polski\"\n\
             [[language]]\ncode = \"en-XA\"\nname = \"Pseudo\"\npseudo = \"en\"\n",
            [
                (
                    "en",
                    "a.ftl",
                    "hello = Hello\n    .tip = Say it\nonly-en = Only English\npackets = { $count ->\n    [one] one packet\n   *[other] { $count } packets\n}\n",
                ),
                (
                    "pl",
                    "a.ftl",
                    "hello = Cześć\npackets = { $count ->\n    [one] { $count } pakiet\n    [few] { $count } pakiety\n   *[many] { $count } pakietów\n}\n",
                ),
            ],
        )
        .unwrap()
    }

    #[test]
    fn formats_with_fallback_to_english() {
        let l10n = Localizer::new(&catalog(), "pl");
        assert_eq!(l10n.format("hello", None), "Cześć");
        assert_eq!(l10n.format("only-en", None), "Only English");
        assert_eq!(
            l10n.format("missing-everywhere", None),
            "missing-everywhere"
        );
    }

    #[test]
    fn formats_attributes_with_fallback() {
        let l10n = Localizer::new(&catalog(), "pl");
        // Polish "hello" has no `.tip`; English has.
        assert_eq!(l10n.format_attribute("hello", "tip", None), "Say it");
        assert_eq!(l10n.format_attribute("hello", "nope", None), "hello.nope");
    }

    #[test]
    fn uses_polish_plural_rules() {
        let l10n = Localizer::new(&catalog(), "pl");
        let format = |n: i64| {
            let mut args = FluentArgs::new();
            args.set("count", n);
            l10n.format("packets", Some(&args))
        };
        assert_eq!(format(1), "1 pakiet");
        assert_eq!(format(3), "3 pakiety");
        assert_eq!(format(5), "5 pakietów");
    }

    #[test]
    fn pseudo_language_transforms_english() {
        let l10n = Localizer::new(&catalog(), "en-XA");
        assert_eq!(l10n.format("hello", None), "Ħḗḗŀŀǿǿ");
    }

    #[test]
    fn is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Localizer>();
    }
}
