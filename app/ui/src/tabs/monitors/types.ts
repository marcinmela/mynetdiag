// What the monitors commands (app/src-tauri/src/commands/monitors.rs; S15, ADR 019; S16,
// ADR 020) send and take. Field names are the Rust ones in camelCase.
import type { ServerChoice } from '../tools/speedTypes';

export type MonitorKind =
  | 'icmp'
  | 'tcp'
  | 'dns'
  | 'http'
  | 'mtr'
  | 'flowTest'
  | 'publicIp'
  | 'ntp'
  | 'wifi'
  | 'speed'
  | 'bufferbloat';

export const MONITOR_KINDS: readonly MonitorKind[] = [
  'icmp',
  'tcp',
  'dns',
  'http',
  'mtr',
  'flowTest',
  'publicIp',
  'ntp',
  'wifi',
  'bufferbloat',
  'speed',
];

/** `lagtrail_probe::dig::Transport`: how a DNS monitor asks (S21). */
export type DnsProtocol = 'udp' | 'tcp' | 'dot' | 'doh' | 'doq';

/** `lagtrail_core::monitor::MonitorConfig`: tagged by `kind`, unknown fields refused. */
export type MonitorConfig =
  | { kind: 'icmp'; target: string; count?: number; payloadLen?: number; timeoutMs?: number }
  | { kind: 'tcp'; target: string; port: number; timeoutMs?: number }
  | {
      kind: 'dns';
      server: string;
      name: string;
      recordType?: string;
      randomSubdomain?: boolean;
      timeoutMs?: number;
      /** S21: UDP when absent. */
      protocol?: DnsProtocol;
      tlsName?: string;
      dohPath?: string;
    }
  | { kind: 'http'; url: string; expectStatus?: number; timeoutMs?: number }
  | { kind: 'mtr'; target: string; maxHops?: number }
  | { kind: 'flowTest'; target: string; flows?: number; repetitions?: number; port?: number }
  | { kind: 'publicIp' }
  | { kind: 'ntp'; server: string }
  /** S20: the Wi-Fi connection, read from the OS (macOS only until stage 7). */
  | { kind: 'wifi' }
  | { kind: 'speed'; server?: ServerChoice; durationS?: number }
  | { kind: 'bufferbloat'; server?: ServerChoice; durationS?: number };

/** DESIGN §5.3. */
export type SampleStatus = 'ok' | 'timeout' | 'error' | 'skipped' | 'blocked';

export interface SampleView {
  t: number;
  valueMs: number | null;
  status: SampleStatus;
  stalled: boolean;
}

export interface MonitorView {
  id: number;
  /** Empty: named automatically from the type and target (`names.ts`). */
  name: string;
  kind: MonitorKind;
  config: MonitorConfig;
  intervalMs: number;
  enabled: boolean;
  created: number;
  updated: number;
  packetsPerSecond: number;
  last: SampleView | null;
}

/** `monitors_create` / `monitors_update`. Always send `enabled`: it defaults to true. */
export interface MonitorInput {
  name: string;
  intervalMs: number;
  config: MonitorConfig;
  enabled: boolean;
}

export interface SchedulerStatus {
  started: boolean;
  monitors: number;
  running: number;
  /** `GapReason`: why measurements are paused, if they are. */
  paused: GapReason | null;
  networkId: number | null;
  metered: boolean;
  online: boolean;
}

export interface MonitorsStatus {
  scheduler: SchedulerStatus;
  packetsPerSecond: number;
  budgetPacketsPerSecond: number;
  storage: { samples: number; aggregates: number; gaps: number; networks: number; bytes: number };
  /** The database holds the generated week of `--monitors-seed-week`: nothing is measured. */
  synthetic: boolean;
}

export type GapReason =
  'sleep' | 'network-change' | 'metered' | 'offline' | 'paused' | 'not-running' | 'load';

export interface GapView {
  start: number;
  /** `null` while the gap is still open. */
  end: number | null;
  reason: GapReason;
}

export interface TemplateMonitor {
  config: MonitorConfig;
  intervalMs: number;
}

/** `monitors_template_plan`: a template's monitor and the one you already have, if any. */
export interface TemplatePlanItem {
  config: MonitorConfig;
  intervalMs: number;
  /** Same configuration; its interval and on/off state may differ from the template's. */
  existing: MonitorView | null;
}

/** `monitors_apply_template`. */
export interface TemplateResult {
  created: MonitorView[];
  /** Existing monitors given the template's interval and turned on. */
  updated: MonitorView[];
}

export type TemplateId = 'basic' | 'gaming' | 'remoteWork' | 'ispComplaint' | 'dnsProtocols';

export interface Template {
  id: TemplateId;
  /** `host`: the template asks for a host name, written `{host}` in its configurations. */
  param: 'host' | null;
  monitors: TemplateMonitor[];
  /** Parts of the template this version cannot measure yet. */
  missing: ('bufferbloat' | 'weeklyReport')[];
}

// Alerts (S17, ADR 022): `app/src-tauri/src/monitors/alert_rules.rs`.

/**
 * What a rule watches: timeouts and errors (%), median / 95th percentile latency (ms), or the
 * median Wi-Fi signal (dBm, bad when below the threshold; Wi-Fi monitors only, S20).
 */
export type AlertMetric = 'failures' | 'latency-p50' | 'latency-p95' | 'signal-p50';

export const ALERT_METRICS: readonly AlertMetric[] = ['failures', 'latency-p50', 'latency-p95'];

/** The metrics a monitor of `kind` can have rules on. */
export function alertMetrics(kind: MonitorKind): readonly AlertMetric[] {
  return kind === 'wifi' ? ['signal-p50'] : ALERT_METRICS;
}

/** `lagtrail_core::monitor::alerts::Phase`. */
export type AlertPhase = 'ok' | 'pending' | 'raised' | 'clearing';

export interface AlertRuleView {
  id: number;
  monitorId: number;
  metric: AlertMetric;
  threshold: number;
  triggerMin: number;
  clearMin: number;
  notify: boolean;
  diagnose: boolean;
  enabled: boolean;
  phase: AlertPhase;
  /** When the open alert's problem began. */
  since: number | null;
  peak: number | null;
}

export interface AlertRuleInput {
  id: number | null;
  monitorId: number;
  metric: AlertMetric;
  threshold: number;
  triggerMin: number;
  clearMin: number;
  notify: boolean;
  diagnose: boolean;
  enabled: boolean;
}
