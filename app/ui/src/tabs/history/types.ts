// What the History commands (app/src-tauri/src/commands/history.rs; S17, ADR 022) send and
// take. Field names are the Rust ones in camelCase.

export type EntryKind = 'alert' | 'annotation' | 'gap' | 'run' | 'public-ip';

export const ENTRY_KINDS: readonly EntryKind[] = ['alert', 'annotation', 'gap', 'run', 'public-ip'];

/** `lagtrail_core::export::TimelineEntry`. */
export interface TimelineEntry {
  kind: EntryKind;
  start: number;
  end: number | null;
  monitorId: number | null;
  data: EntryData;
}

/** The entry's own fields, by kind. */
export interface EntryData {
  // alert
  eventId?: number;
  ruleId?: number;
  metric?: 'failures' | 'latency-p50' | 'latency-p95' | 'signal-p50';
  threshold?: number;
  trigger?: number;
  clear?: number;
  peak?: number;
  raisedAt?: number;
  clearedAt?: number;
  closedBy?: 'rule-changed' | 'disabled';
  runId?: number;
  // annotation
  id?: number;
  text?: string;
  // gap
  reason?: string;
  open?: boolean;
  // run
  suite?: string;
  state?: string;
  mainFinding?: {
    id: string;
    level: string;
    titleId: string | null;
    levelId: string | null;
  } | null;
  // public-ip
  previous?: string;
  address?: string;
}

export interface Timeline {
  entries: TimelineEntry[];
}

/** One hour of the availability calendar. */
export interface HourView {
  t: number;
  measured: number;
  failed: number;
}

export interface AnnotationInput {
  t: number;
  end: number | null;
  text: string;
}
