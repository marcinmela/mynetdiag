// Pseudo-language en-XA: the same mapping as crates/lagtrail-i18n/src/pseudo.rs.

const FROM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
const TO = [...'ȧƀƈḓḗƒɠħīĵķŀḿƞǿƥɋřşŧŭṽẇẋẏẑȦƁƇḒḖƑƓĦĪĴĶĿḾȠǾƤɊŘŞŦŬṼẆẊẎẐ'];
const VOWELS = 'aeiouAEIOU';

/** Replaces ASCII letters with accented look-alikes and doubles vowels. */
export function pseudolocalize(text: string): string {
  let out = '';
  for (const char of text) {
    const index = FROM.indexOf(char);
    const mapped = index >= 0 ? (TO[index] ?? char) : char;
    out += VOWELS.includes(char) ? mapped + mapped : mapped;
  }
  return out;
}
