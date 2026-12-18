// Shapes of `overview_summary` (app/src-tauri/src/commands/overview/summary.rs; ADR 016).
// Each type names its Rust twin.

import type { OutcomeKind, RunId } from '../../api';
import type { Duplex, InterfaceKind, NetworkView } from '../connection/types';

/** `summary::Health`. */
export type Health = 'ok' | 'warning' | 'problem' | 'unknown';

/** `summary::SeriesStats`. */
export interface SeriesStats {
  sent: number;
  answered: number;
  lost: number;
  late: number;
  medianMs: number | null;
  p95Ms: number | null;
  jitterMs: number | null;
}

/** `scan::SkipReason` (crates/lagtrail-core). */
export type SkipReason =
  'no_gateway' | 'local_network_blocked' | 'no_dns_servers' | 'no_dead_flows' | 'not_reached';

/** `summary::PathNode`. */
export type PathNode =
  | {
      segment: 'computer';
      health: Health;
      os: string;
      osVersion: string | null;
      watchdogOverruns: number | null;
    }
  | {
      segment: 'connection';
      health: Health;
      interface: string | null;
      kind: InterfaceKind | null;
      speedBps: number | null;
      duplex: Duplex | null;
      errors: number | null;
    }
  | {
      segment: 'router';
      health: Health;
      gateway: string | null;
      stats: SeriesStats | null;
      skipped: SkipReason | null;
    }
  | {
      segment: 'isp';
      health: Health;
      hop: string | null;
      hopRttMs: number | null;
      asn: number | null;
      asName: string | null;
    }
  | { segment: 'internet'; health: Health; targets: number; stats: SeriesStats | null }
  | { segment: 'dns'; health: Health; servers: string[]; stats: SeriesStats | null };

/** `lagtrail_diagnosis::Kind`. */
export type FindingKind = 'problem' | 'location' | 'note' | 'warning' | 'healthy';

/** `summary::FindingRef`. The message ids come from Rust (`lagtrail_diagnosis::messages`). */
export interface FindingRef {
  id: string;
  kind: FindingKind | null;
  titleId: string | null;
  levelId: string | null;
}

/** `summary::RunRef`. */
export interface RunRef {
  id: RunId;
  /** Unix milliseconds. */
  started: number;
  outcome: OutcomeKind;
  sameNetwork: boolean | null;
}

/** `summary::Point`: Unix milliseconds and a value; `null` is a gap. */
export type Point = [number, number | null];

/** `summary::Chart`. */
export interface Chart {
  gateway: Point[];
  internet: Point[];
  dns: Point[];
  /** Percent of the internet probes of each round. */
  loss: Point[];
}

/** `summary::EventItem`. */
export interface EventItem {
  runId: RunId;
  /** Unix milliseconds. */
  started: number;
  outcome: OutcomeKind | null;
  finding: FindingRef | null;
}

/** `summary::Origin`. */
export interface Origin {
  asn: number;
  name: string | null;
}

/** `summary::OverviewSummary`. */
export interface OverviewSummary {
  network: NetworkView | null;
  recognizable: boolean;
  origin: Origin | null;
  run: RunRef | null;
  main: FindingRef | null;
  path: PathNode[];
  chart: Chart | null;
  events: EventItem[];
}
