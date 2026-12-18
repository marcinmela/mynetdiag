// Shapes of the Tools tab's commands (app/src-tauri/src/commands/tools*). Each mirrors the Rust
// type named in its comment; keep the two in step (ADR 018).
import type { SpeedView } from './speedTypes';

/** `ToolRequest` tag. */
export type ToolId = 'ping' | 'trace' | 'dns' | 'tcp' | 'http' | 'whoami' | 'speed';

/** `DnsRecordType` (lagtrail-probe). */
export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'NS' | 'PTR' | 'SOA' | 'TXT' | 'DNSKEY';

export type TraceProtocol = 'icmp' | 'udp' | 'tcp';
export type DnsProtocol = 'udp' | 'tcp' | 'dot' | 'doh' | 'doq';
export type HttpMethod = 'get' | 'head';

/** `request::ToolRequest`; also the `config` of the monitor it becomes. */
export type ToolRequest =
  | {
      tool: 'ping';
      target: string;
      count: number;
      intervalMs: number;
      timeoutMs: number;
      payload: number;
    }
  | {
      tool: 'trace';
      target: string;
      protocol: TraceProtocol;
      port: number;
      maxHops: number;
      rounds: number;
      timeoutMs: number;
    }
  | {
      tool: 'dns';
      server: string;
      protocol: DnsProtocol;
      name: string;
      recordType: DnsRecordType;
      timeoutMs: number;
      /** Encrypted protocols: the certificate's name (empty: the server's name). */
      tlsName?: string;
      /** DoH: the query's path (empty: /dns-query). */
      dohPath?: string;
    }
  | { tool: 'tcp'; target: string; port: number; count: number; timeoutMs: number }
  | { tool: 'http'; url: string; method: HttpMethod; timeoutMs: number }
  | { tool: 'whoami' }
  | { tool: 'speed'; allowMetered: boolean };

/** `ErrorCode` (lagtrail-probe). */
export type ErrorCode =
  | {
      code:
        | 'connection_refused'
        | 'port_unreachable'
        | 'host_unreachable'
        | 'network_unreachable'
        | 'admin_prohibited'
        | 'time_exceeded'
        | 'addr_in_use'
        | 'addr_not_available'
        | 'network_down'
        | 'malformed_reply'
        | 'certificate'
        | 'tls';
    }
  | { code: 'unreachable'; value: number }
  | { code: 'http_status'; value: number }
  | { code: 'invalid_spec'; value: string }
  | { code: 'os'; value: number };

/** `ProbeStatus` (lagtrail-probe, ADR 009). */
export type ProbeStatus =
  | { status: 'ok' }
  | { status: 'timeout' }
  | { status: 'error'; detail: ErrorCode }
  | {
      status: 'skipped';
      detail: { reason: 'cancelled' } | { reason: 'unsupported'; feature: string };
    }
  | {
      status: 'blocked';
      detail: { permission: 'icmp_socket' } | { permission: 'os'; errno: number };
    };

/** `view::Sample`. */
export type Sample = ProbeStatus & {
  seq: number;
  rttMs: number | null;
  lateMs: number | null;
  from: string | null;
};

/** `view::Summary`. */
export interface Summary {
  sent: number;
  answered: number;
  late: number;
  lost: number;
  errors: number;
  notMeasured: number;
  minMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  stdevMs: number | null;
  jitterMs: number | null;
}

export interface PingResult {
  address: string;
  count: number;
  summary: Summary;
  samples: Sample[];
}

export interface TcpResult {
  address: string;
  port: number;
  count: number;
  summary: Summary;
  samples: Sample[];
}

/** `HopVerdict` (lagtrail-probe, ADR 011). */
export type HopVerdict =
  | 'responding'
  | 'silent'
  | 'rate_limited'
  | 'lossy'
  | 'destination'
  | 'inconclusive'
  | 'beyond_reach';

export interface HopView {
  ttl: number;
  sent: number;
  answered: number;
  /** 0–1. */
  missing: number;
  responders: string[];
  lastMs: number | null;
  avgMs: number | null;
  minMs: number | null;
  maxMs: number | null;
  stdevMs: number | null;
  verdict: HopVerdict;
}

export interface TraceResult {
  address: string;
  rounds: number;
  plannedRounds: number;
  hops: HopView[];
  destinationTtl: number | null;
  destinationLoss: number | null;
  lossFromTtl: number | null;
  stopped: ProbeStatus | null;
}

export interface RecordView {
  name: string;
  ttl: number;
  class: string;
  recordType: string;
  data: string;
}

export type DnsResult = ProbeStatus & {
  server: string;
  name: string;
  protocol: DnsProtocol;
  rttMs: number | null;
  connectMs: number | null;
  rcode: number | null;
  rcodeName: string | null;
  flags: {
    authoritative: boolean;
    truncated: boolean;
    recursionDesired: boolean;
    recursionAvailable: boolean;
    authenticData: boolean;
    checkingDisabled: boolean;
  };
  answers: RecordView[];
  authority: RecordView[];
  additional: RecordView[];
  bytes: number;
  /** Encrypted protocols: the TLS or QUIC handshake, and the session. */
  handshakeMs: number | null;
  tlsVersion: string | null;
  tlsCipher: string | null;
  /** A technical detail of a failure (not translated). */
  errorDetail: string | null;
};

/** `HttpPhase`, `HttpErrorKind` (lagtrail-probe::http). */
export type HttpPhase = 'url' | 'dns' | 'connect' | 'tls' | 'request' | 'response' | 'body';
export type HttpErrorKind =
  | 'invalid_url'
  | 'timeout'
  | 'cancelled'
  | 'name_not_resolved'
  | 'connection_refused'
  | 'unreachable'
  | 'connection_reset'
  | 'certificate'
  | 'tls'
  | 'protocol'
  | 'blocked'
  | 'other';

export interface HttpView {
  url: string;
  error: { phase: HttpPhase; kind: HttpErrorKind; detail: string | null } | null;
  address: string | null;
  port: number | null;
  dnsMs: number | null;
  connectMs: number | null;
  tlsMs: number | null;
  firstByteMs: number | null;
  bodyMs: number | null;
  totalMs: number;
  tlsVersion: string | null;
  tlsCipher: string | null;
  status: number | null;
  version: string | null;
  location: string | null;
  server: string | null;
  contentType: string | null;
  contentLength: number | null;
  bodyBytes: number;
  bodyTruncated: boolean;
}

export type LookupState = 'found' | 'notFound' | 'failed' | 'skipped';

export interface WhoamiResult {
  address: string | null;
  addressLookup: LookupState;
  addressStatus: ProbeStatus | null;
  origin: {
    asn: number;
    name: string | null;
    prefix: string;
    country: string;
    registry: string;
    otherAsns: number[];
  } | null;
  originLookup: LookupState;
  originStatus: ProbeStatus | null;
}

/** `view::ToolResult`. */
export type ToolResult =
  | ({ tool: 'ping' } & PingResult)
  | ({ tool: 'trace' } & TraceResult)
  | ({ tool: 'dns' } & DnsResult)
  | ({ tool: 'tcp' } & TcpResult)
  | ({ tool: 'http' } & HttpView)
  | ({ tool: 'whoami' } & WhoamiResult)
  | ({ tool: 'speed' } & SpeedView);

/** `runs::RunState`. */
export type RunState = 'running' | 'completed' | 'stopped' | 'timeLimit' | 'failed';

/** `runs::RunFailure`. */
export type RunFailure =
  { code: 'notResolved'; detail: string } | { code: 'ipv6NotSupported' } | { code: 'interrupted' };

export type ToolRunId = number;

/** `runs::ToolRun`. */
export interface ToolRun {
  id: ToolRunId;
  request: ToolRequest;
  startedAt: number;
  finishedAt: number | null;
  timeLimitMs: number;
  state: RunState;
  failure: RunFailure | null;
  address: string | null;
  result: ToolResult | null;
}
