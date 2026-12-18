// Hiding addresses in screenshots (DESIGN §12.3; S17, ADR 022).
//
// A minimal list of what counts as an identifier in a picture: IPv4 and IPv6 addresses and MAC
// addresses. Host names are kept (they are targets the user chose, like example.com). S19 owns
// per-field anonymisation of reports (`lagtrail-report`); this list is the UI's own until the
// two are unified (ADR 022).
//
// Addresses are replaced, not blurred: a blur of a few digits can sometimes be undone.

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4 = `\\b${OCTET}(?:\\.${OCTET}){3}\\b`;
const MAC = '\\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\\b';
// IPv6 candidates: hex groups with two or more colons; `looksLikeIpv6` keeps out times (`12:30:45`).
const IPV6 = '(?<![\\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\\w:])';

/** What replaces each kind of address. */
export const MASKS = {
  ipv4: '•••.•••.•••.•••',
  ipv6: '••••:••••::••••',
  mac: '••:••:••:••:••:••',
  /** A Wi-Fi network name (S20): text marked `data-mask="wifi-name"`, and chart labels. */
  wifiName: '••••••',
} as const;

const PATTERN = new RegExp(`(${MAC})|(${IPV4})|(${IPV6})`, 'g');

/** An IPv6 candidate is an address when compressed (`::`) or written out in full (7 colons). */
function looksLikeIpv6(text: string): boolean {
  const colons = text.split(':').length - 1;
  return /[0-9A-Fa-f]/.test(text) && (text.includes('::') || colons === 7);
}

/** `text` with every IP and MAC address replaced by dots. */
export function maskIdentifiers(text: string): string {
  return text.replace(PATTERN, (match, mac?: string, ipv4?: string, ipv6?: string) => {
    if (mac) return MASKS.mac;
    if (ipv4) return MASKS.ipv4;
    if (ipv6 && looksLikeIpv6(ipv6)) return MASKS.ipv6;
    return match;
  });
}

/** Whether `text` holds an address that [`maskIdentifiers`] would replace. */
export function hasIdentifier(text: string): boolean {
  return maskIdentifiers(text) !== text;
}

/**
 * Names made unique by numbering repeats ("DNS •••.•••.•••.••• (2)"): two monitors whose names
 * differ only by an address would otherwise share one legend entry once masked.
 */
export function uniqueNames(names: readonly string[]): string[] {
  const total = new Map<string, number>();
  for (const n of names) total.set(n, (total.get(n) ?? 0) + 1);
  const seen = new Map<string, number>();
  return names.map((n) => {
    if ((total.get(n) ?? 0) < 2) return n;
    const i = (seen.get(n) ?? 0) + 1;
    seen.set(n, i);
    return `${n} (${i})`;
  });
}
