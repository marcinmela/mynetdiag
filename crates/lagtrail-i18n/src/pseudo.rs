//! Pseudo-language `en-XA`: accented and lengthened English.
//!
//! It shows texts that bypass the translation files (they stay plain ASCII) and
//! layouts that break with longer translations. The UI uses the same mapping
//! (`app/ui/src/i18n/pseudo.ts`).

use std::borrow::Cow;

const FROM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const TO: &str = "ȧƀƈḓḗƒɠħīĵķŀḿƞǿƥɋřşŧŭṽẇẋẏẑȦƁƇḒḖƑƓĦĪĴĶĿḾȠǾƤɊŘŞŦŬṼẆẊẎẐ";

/// Replaces ASCII letters with accented look-alikes and doubles vowels
/// (about 30–40% longer text).
pub fn pseudolocalize(text: &str) -> Cow<'_, str> {
    if !text.chars().any(|c| c.is_ascii_alphabetic()) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        let mapped = FROM
            .chars()
            .position(|f| f == c)
            .and_then(|i| TO.chars().nth(i))
            .unwrap_or(c);
        out.push(mapped);
        if "aeiouAEIOU".contains(c) {
            out.push(mapped);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accents_and_lengthens() {
        assert_eq!(pseudolocalize("Settings"), "Şḗḗŧŧīīƞɠş");
        assert_eq!(pseudolocalize("Wi-Fi"), "Ẇīī-Ƒīī");
    }

    #[test]
    fn keeps_text_without_letters() {
        assert!(matches!(pseudolocalize("42 %"), Cow::Borrowed("42 %")));
    }

    #[test]
    fn tables_have_the_same_length() {
        assert_eq!(FROM.chars().count(), TO.chars().count());
    }
}
