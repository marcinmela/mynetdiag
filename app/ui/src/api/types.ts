// Shapes of the Rust commands and events of the shell (ADR 015). Each mirrors a Rust type named in
// its comment; keep the two in step. Types used by one tab only live in that tab's folder.

/** `RunId` (crates/lagtrail-store). */
export type RunId = number;

/** `scan::OutcomeKind`. */
export type OutcomeKind =
  'completed' | 'time_limit' | 'invalidated' | 'no_fingerprint' | 'cancelled' | 'interrupted';

/** `scan::Phase`. */
export type ScanPhase = 'starting' | 'fingerprint' | 'stage' | 'final_check';

/** `scan::ScanProgress`. */
export interface ScanProgress {
  phase: ScanPhase;
  /** The running stage, from 0, in the `stage` phase. */
  stage: number | null;
  stages: number;
  /** Unix milliseconds. */
  startedAt: number;
  timeLimitMs: number;
}

/** `scan::ScanStatus`: the running scan. */
export interface ScanStatus {
  runId: RunId;
  progress: ScanProgress;
}

/** `scan::MainFinding`. The message ids come from Rust (`lagtrail_diagnosis::messages`). */
export interface MainFinding {
  id: string;
  level: string;
  titleId: string | null;
  levelId: string | null;
}

/** `scan::RunListItem`. */
export interface RunListItem {
  id: RunId;
  suite: string;
  /** Unix milliseconds. */
  started: number;
  /** `null` while the run is in progress. */
  outcome: OutcomeKind | null;
  durationMs: number | null;
  mainFinding: MainFinding | null;
}

/** `scan::RunDetail`. The report and findings are typed by the tabs that use them (S13). */
export interface RunDetail extends RunListItem {
  report: unknown;
  findings: unknown[];
  main: number | null;
}

/** `PermissionState` (crates/lagtrail-platform). */
export type PermissionState =
  | 'granted'
  | 'denied'
  | 'not-determined'
  | 'restricted'
  | 'service-disabled'
  | 'not-required'
  | 'unknown';

/** `permissions::LocalNetworkStatus`. */
export interface LocalNetworkStatus {
  state: PermissionState;
  checkedAt: number;
  source: 'check' | 'scan';
}

/** `permissions::PermissionsStatus`. */
export interface PermissionsStatus {
  os: 'macos' | 'windows' | 'linux';
  localNetwork: LocalNetworkStatus | null;
  location: PermissionState;
  icmp: PermissionState;
}

/** `permissions::SettingsPane`. */
export type SettingsPane = 'local-network' | 'location';

/** `db::StorageProblem`. */
export type StorageProblem = 'newer-schema' | 'open-failed';

/** `commands::shell::ShellInfo`. */
export interface ShellInfo {
  version: string;
  storageProblem: StorageProblem | null;
}

/** `commands::CommandError`: what a failed command rejects with. */
export interface CommandError {
  code: string;
  detail?: string;
}

/** `events::AppEvent`. */
export type AppEvent =
  | { kind: 'scanProgress'; runId: RunId; progress: ScanProgress }
  | { kind: 'scanFinished'; runId: RunId; outcome: OutcomeKind; saved: boolean }
  | { kind: 'navigate'; tab: string }
  | { kind: 'toolUpdated'; runId: number; finished: boolean }
  | { kind: 'experimentUpdated'; experimentId: number }
  | { kind: 'alertChanged'; ruleId: number; monitorId: number; raised: boolean };
