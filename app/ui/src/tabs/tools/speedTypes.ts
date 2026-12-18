// Shapes of the speed test (S22, ADR 027): `lagtrail_core::speed` and `app/src-tauri/src/speed.rs`.
// Each mirrors the Rust type named in its comment; keep the two in step.
import type { FindingView } from '../diagnostics/types';

/** `speed::Direction`. */
export type Direction = 'download' | 'upload';
/** `run::Phase`. */
export type SpeedPhase = 'locate' | 'idle' | 'download' | 'upload';
/** `grade::Grade`. */
export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';
/** `policy::ServerKind`. */
export type ServerKind = 'mlab' | 'cloudflare' | 'own';

/** `policy::ServerChoice`. */
export type ServerChoice =
  | { kind: 'mlab' }
  | { kind: 'cloudflare' }
  | { kind: 'ndt7'; url: string }
  | { kind: 'http'; downloadUrl: string; uploadUrl?: string | null; streams: number };

/** `policy::SpeedSettings`. */
export interface SpeedSettings {
  server: ServerChoice;
  maxMbPerTest: number;
  dailyLimitMb: number;
  latencyTarget: string;
}

/** `policy::ConsentRecord`. */
export interface ConsentRecord {
  version: number;
  at: number;
}

/** `commands::settings::SpeedSettingsView`. */
export interface SpeedSettingsView {
  settings: SpeedSettings;
  consent: { mlab?: ConsentRecord; own?: ConsentRecord; cloudflare?: ConsentRecord };
  mlabConsent: boolean;
  ownConsent: boolean;
  cloudflareConsent: boolean;
  usedTodayBytes: number;
  dailyLimitBytes: number;
  perTestMb: [number, number];
  dailyMb: [number, number];
  /** The connection is metered (`null`: unknown). */
  metered: boolean | null;
}

/** `speed::Progress` (durations as `{ secs, nanos }`). */
export interface SpeedProgress {
  direction: Direction;
  elapsed: { secs: number; nanos: number };
  bytes: number;
  bps: number;
}

/** `run::LatencySample`. */
export interface LatencySample {
  phase: SpeedPhase;
  atMs: number;
  rttMs: number | null;
}

/** `grade::LatencyStats`. */
export interface LatencyStats {
  sent: number;
  lost: number;
  minMs: number | null;
  p50Ms: number | null;
  p90Ms: number | null;
  maxMs: number | null;
  jitterMs: number | null;
}

/** `speed::StopReason`. */
export type StopReason = 'completed' | 'byte_limit' | 'cancelled' | 'failed';

/** The parts of `speed::TransferResult` the tab shows. */
export interface TransferResult {
  direction: Direction;
  stop: StopReason;
  streams: number;
  bytes: number;
}

/** `run::PhaseReport`. */
export interface PhaseReport {
  transfer: TransferResult;
  bps: number | null;
  latency: LatencyStats;
  increaseMs: number | null;
  grade: Grade | null;
}

/** `run::SpeedReport`. */
export interface SpeedReport {
  startedAt: number;
  durationMs: number;
  server: { kind: 'mlab' | 'cloudflare' | 'ndt7' | 'http'; machine: string | null };
  latencyTarget: string;
  latencyProtocol: 'icmp' | 'tcp';
  idle: LatencyStats;
  download: PhaseReport | null;
  upload: PhaseReport | null;
  increaseMs: number | null;
  grade: Grade | null;
  rpm: number | null;
  bytes: number;
  outcome: 'completed' | 'cancelled' | 'failed';
  failure: { kind: 'locate'; error: { kind: string } } | { kind: 'noTransfer' } | null;
  samples: LatencySample[];
}

/** `speed::SpeedView` (app). */
export interface SpeedView {
  phase: SpeedPhase | null;
  progress: SpeedProgress | null;
  downloadBps: number | null;
  uploadBps: number | null;
  samples: LatencySample[];
  report: SpeedReport | null;
  findings: FindingView[];
  /** The findings' Fluent arguments. */
  args: Record<string, number | string>;
  testId: number | null;
}

/** `speed::SpeedTestSummary`. */
export interface SpeedTestSummary {
  id: number;
  started: number;
  origin: 'manual' | 'monitor';
  monitorId: number | null;
  serverKind: 'mlab' | 'cloudflare' | 'ndt7' | 'http';
  downloadBps: number | null;
  uploadBps: number | null;
  idleMs: number | null;
  increaseMs: number | null;
  grade: Grade | null;
  bytes: number;
  outcome: 'completed' | 'cancelled' | 'failed';
}

/** `policy::Refusal` (the detail of a `speed-*` error). */
export type Refusal =
  | { code: 'consent-required'; server: ServerKind }
  | { code: 'metered' }
  | { code: 'data-limit'; used: number; limit: number }
  | { code: 'mlab-limit'; done: number; limit: number };
