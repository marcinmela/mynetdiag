// Texts of the Wi-Fi tab. Message ids are literals, so `cargo xtask i18n check` sees them
// (docs/CONTRIBUTING-TABS.md).
import type { useT } from '../../i18n';
import type {
  Connection,
  Quality,
  Security,
  SignalPoint,
  Standard,
  WifiEvent,
  WifiState,
} from './types';

type T = ReturnType<typeof useT>;

export function stateText(t: T, state: WifiState): string {
  switch (state) {
    case 'associated':
      return t('wifi-state-associated');
    case 'not-associated':
      return t('wifi-state-not-associated');
    case 'off':
      return t('wifi-state-off');
    case 'no-wifi':
      return t('wifi-state-no-wifi');
    case 'read-failed':
      return t('wifi-state-read-failed');
    case 'not-supported':
      return t('wifi-state-not-supported');
  }
}

export function qualityText(t: T, quality: Quality): string {
  switch (quality) {
    case 'good':
      return t('wifi-quality-good');
    case 'fair':
      return t('wifi-quality-fair');
    case 'weak':
      return t('wifi-quality-weak');
  }
}

export const QUALITY_COLORS: Record<Quality, string> = {
  good: 'teal',
  fair: 'yellow',
  weak: 'red',
};

export function standardText(t: T, standard: Standard): string {
  switch (standard) {
    case 'legacy':
      return t('wifi-standard-legacy');
    case 'wifi4':
      return t('wifi-standard-wifi4');
    case 'wifi5':
      return t('wifi-standard-wifi5');
    case 'wifi6':
      return t('wifi-standard-wifi6');
    case 'wifi7':
      return t('wifi-standard-wifi7');
  }
}

export function securityText(t: T, security: Security): string {
  switch (security) {
    case 'open':
      return t('wifi-security-open');
    case 'owe':
      return t('wifi-security-owe');
    case 'wep':
      return t('wifi-security-wep');
    case 'wpa':
      return t('wifi-security-wpa');
    case 'wpa-wpa2':
      return t('wifi-security-wpa-wpa2');
    case 'wpa2':
      return t('wifi-security-wpa2');
    case 'wpa3':
      return t('wifi-security-wpa3');
    case 'wpa3-transition':
      return t('wifi-security-wpa3-transition');
    case 'enterprise':
      return t('wifi-security-enterprise');
  }
}

/** "Channel 36, 5 GHz, 80 MHz". */
export function channelText(t: T, c: Pick<Connection, 'channel' | 'band' | 'channelWidthMhz'>) {
  if (c.channel === null) return '—';
  return t('wifi-channel-value', {
    channel: c.channel,
    band: c.band ?? '?',
    width: c.channelWidthMhz ?? 0,
  });
}

/** "−61 dBm". */
export function dbm(t: T, value: number | null): string {
  return value === null ? '—' : t('wifi-dbm', { value });
}

/** "20 s", "3 min". */
export function durationText(t: T, ms: number): string {
  const s = Math.round(ms / 1000);
  return s < 120 ? t('wifi-seconds', { n: s }) : t('wifi-minutes', { n: Math.round(s / 60) });
}

/** One line of the roaming and disconnects list. */
export function eventText(t: T, e: WifiEvent): string {
  switch (e.kind) {
    case 'roamed':
      return t('wifi-event-roamed', {
        from: e.fromChannel ?? '?',
        to: e.toChannel ?? '?',
        before: e.fromRssiDbm ?? '?',
        after: e.toRssiDbm ?? '?',
      });
    case 'disconnected':
      return e.durationMs === null
        ? t('wifi-event-disconnected-open')
        : t('wifi-event-disconnected', { duration: durationText(t, e.durationMs) });
    case 'channelChanged':
      return t('wifi-event-channel', { from: e.fromChannel, to: e.toChannel });
  }
}

/** What the signal of a range was: median, weakest, and the share of weak points. */
export interface SignalSummary {
  median: number;
  min: number;
  weakShare: number;
}

/** Below this RSSI the signal is weak (`lagtrail_core::wifi::WEAK_RSSI_DBM`). */
export const WEAK_RSSI_DBM = -75;
/** Below this RSSI it is only fair. */
export const FAIR_RSSI_DBM = -67;

export function summarize(points: readonly SignalPoint[]): SignalSummary | null {
  if (points.length === 0) return null;
  const values = points.map((p) => p.rssiDbm).sort((a, b) => a - b);
  const mid = Math.floor(values.length / 2);
  const median = values.length % 2 ? values[mid]! : (values[mid - 1]! + values[mid]!) / 2;
  return {
    median: Math.round(median),
    min: values[0]!,
    weakShare: values.filter((v) => v < WEAK_RSSI_DBM).length / values.length,
  };
}
