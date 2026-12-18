// Types of the Reports tab (S19, ADR 023). They mirror `lagtrail-report` (`Document`,
// `bundle::Imported`) and `commands/reports.rs`; `demo-bundle.json`, written by a Rust test, pins
// the contract.
import type { RunId } from '../../api';
import type { ExperimentId } from '../comparisons/types';

/** `anonymize::AnonymizeOptions`: each class separately (DESIGN §13). */
export interface AnonymizeOptions {
  localAddresses: boolean;
  macAddresses: boolean;
  ssid: boolean;
  publicAddress: boolean;
}

export type ReportSource =
  { kind: 'experiment'; id: ExperimentId } | { kind: 'run'; id: RunId } | { kind: 'demo' };

/** `commands::reports::ReportRequest`. */
export interface ReportRequest {
  source: ReportSource;
  language: string;
  anonymize: AnonymizeOptions;
  rawData: boolean;
  utcOffsetMinutes: number;
}

export type SaveFormat = 'pdf' | 'html' | 'markdown' | 'bundle';

export interface Field {
  label: string;
  value: string;
}

export interface FindingBlock {
  title: string;
  level: string;
  kind: 'problem' | 'location' | 'warning' | 'note' | 'healthy';
  detail: string;
  evidence: string[];
}

/** `document::Block`. Every field is plain text. */
export type Block =
  | { type: 'paragraph'; text: string }
  | { type: 'list'; items: string[] }
  | { type: 'fields'; fields: Field[] }
  | { type: 'table'; columns: string[]; rows: string[][]; note: string | null }
  | ({ type: 'finding' } & FindingBlock);

export type SectionId =
  | 'summary'
  | 'technical'
  | 'environment'
  | 'evidence'
  | 'experiment'
  | 'timeline'
  | 'requests'
  | 'appendix';

export interface Section {
  id: SectionId;
  title: string;
  blocks: Block[];
}

/** `document::Document`. */
export interface ReportDocument {
  format: number;
  language: string;
  title: string;
  subtitle: string;
  generated: number;
  anonymized: AnonymizeOptions;
  anonymizedNote: string | null;
  sections: Section[];
  footer: string;
}

/** `commands::reports::ReportView`. */
export interface ReportView {
  document: ReportDocument;
  ticket: string;
}

export interface ManifestFile {
  path: string;
  size: number;
  sha256: string;
}

/** `bundle::Manifest`. */
export interface Manifest {
  format: string;
  version: number;
  app: string;
  appVersion: string;
  created: number;
  language: string;
  anonymized: AnonymizeOptions;
  replaced: Partial<Record<'localAddress' | 'macAddress' | 'ssid' | 'publicAddress', number>>;
  files: ManifestFile[];
}

/** `bundle::Imported`: a bundle from someone else, read-only. */
export interface ImportedBundle {
  manifest: Manifest;
  document: ReportDocument;
  ticket: string | null;
  ignored: string[];
}
