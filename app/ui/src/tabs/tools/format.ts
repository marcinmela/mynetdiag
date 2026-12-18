import type { SpeedView } from './speedTypes';
import type { useT } from '../../i18n';
import type {
  HopVerdict,
  HttpErrorKind,
  HttpPhase,
  HttpView,
  ProbeStatus,
  RunFailure,
  RunState,
  Sample,
  Summary,
  ToolId,
  ToolRun,
} from './types';

type T = ReturnType<typeof useT>;

/** A number input's value, or `fallback` while it is being edited (empty, "-"). */
export function num(value: string | number, fallback: number): number {
  const n = typeof value === 'number' ? value : Number.parseFloat(value);
  return Number.isFinite(n) ? n : fallback;
}

export function ms(t: T, value: number | null | undefined): string {
  return value === null || value === undefined ? t('tools-none') : t('tools-ms', { value });
}

export function percent(t: T, value: number | null | undefined): string {
  return value === null || value === undefined ? t('tools-none') : t('tools-percent', { value });
}

export function toolName(t: T, tool: ToolId): string {
  switch (tool) {
    case 'ping':
      return t('tools-ping');
    case 'trace':
      return t('tools-trace');
    case 'dns':
      return t('tools-dns');
    case 'tcp':
      return t('tools-tcp');
    case 'http':
      return t('tools-http');
    case 'whoami':
      return t('tools-whoami');
    case 'speed':
      return t('tools-speed');
  }
}

export function stateText(t: T, state: RunState): string {
  switch (state) {
    case 'running':
      return t('tools-state-running');
    case 'completed':
      return t('tools-state-completed');
    case 'stopped':
      return t('tools-state-stopped');
    case 'timeLimit':
      return t('tools-state-time-limit');
    case 'failed':
      return t('tools-state-failed');
  }
}

export function failureText(t: T, failure: RunFailure): string {
  switch (failure.code) {
    case 'notResolved':
      return t('tools-failure-not-resolved');
    case 'ipv6NotSupported':
      return t('tools-failure-ipv6');
    case 'interrupted':
      return t('tools-failure-interrupted');
  }
}

/** A probe's status in words; `late` marks a timeout whose answer came after it. */
export function statusText(t: T, status: ProbeStatus, late = false): string {
  switch (status.status) {
    case 'ok':
      return t('tools-status-ok');
    case 'timeout':
      return late ? t('tools-status-late') : t('tools-status-timeout');
    case 'skipped':
      return status.detail.reason === 'cancelled'
        ? t('tools-status-cancelled')
        : t('tools-status-unsupported');
    case 'blocked':
      return t('tools-status-blocked');
    case 'error':
      switch (status.detail.code) {
        case 'connection_refused':
          return t('tools-status-refused');
        case 'port_unreachable':
          return t('tools-status-port-unreachable');
        case 'host_unreachable':
          return t('tools-status-host-unreachable');
        case 'network_unreachable':
          return t('tools-status-network-unreachable');
        case 'admin_prohibited':
          return t('tools-status-prohibited');
        case 'network_down':
          return t('tools-status-network-down');
        case 'malformed_reply':
          return t('tools-status-malformed');
        case 'certificate':
          return t('tools-status-certificate');
        case 'tls':
          return t('tools-status-tls');
        case 'http_status':
          return t('tools-status-http', { code: status.detail.value });
        default: {
          const detail = status.detail;
          const code = 'value' in detail ? `${detail.code} ${detail.value}` : detail.code;
          return t('tools-status-error', { code });
        }
      }
  }
}

/** A sample's result: its time, or its status. */
export function sampleText(t: T, sample: Sample): string {
  if (sample.status === 'ok') return ms(t, sample.rttMs);
  if (sample.status === 'timeout' && sample.lateMs !== null) {
    return `${t('tools-status-late')} (${ms(t, sample.lateMs)})`;
  }
  return statusText(t, sample);
}

export function verdictText(t: T, verdict: HopVerdict): string {
  switch (verdict) {
    case 'responding':
      return t('tools-verdict-responding');
    case 'silent':
      return t('tools-verdict-silent');
    case 'rate_limited':
      return t('tools-verdict-rate-limited');
    case 'lossy':
      return t('tools-verdict-lossy');
    case 'destination':
      return t('tools-verdict-destination');
    case 'inconclusive':
      return t('tools-verdict-inconclusive');
    case 'beyond_reach':
      return t('tools-verdict-beyond-reach');
  }
}

export function phaseText(t: T, phase: HttpPhase): string {
  switch (phase) {
    case 'url':
      return t('tools-http-url-phase');
    case 'dns':
      return t('tools-http-phase-dns');
    case 'connect':
      return t('tools-http-phase-connect');
    case 'tls':
      return t('tools-http-phase-tls');
    case 'request':
      return t('tools-http-request-phase');
    case 'response':
      return t('tools-http-response-phase');
    case 'body':
      return t('tools-http-body-phase');
  }
}

export function httpErrorText(t: T, kind: HttpErrorKind): string {
  switch (kind) {
    case 'invalid_url':
      return t('tools-http-error-invalid-url');
    case 'timeout':
      return t('tools-http-error-timeout');
    case 'cancelled':
      return t('tools-http-error-cancelled');
    case 'name_not_resolved':
      return t('tools-http-error-name');
    case 'connection_refused':
      return t('tools-http-error-refused');
    case 'unreachable':
      return t('tools-http-error-unreachable');
    case 'connection_reset':
      return t('tools-http-error-reset');
    case 'certificate':
      return t('tools-http-error-certificate');
    case 'tls':
      return t('tools-http-error-tls');
    case 'protocol':
      return t('tools-http-error-protocol');
    case 'blocked':
      return t('tools-http-error-blocked');
    case 'other':
      return t('tools-http-error-other');
  }
}

/** The phases of an HTTP request in order, with their durations. */
export function httpPhases(t: T, http: HttpView): { label: string; ms: number | null }[] {
  return [
    { label: t('tools-http-phase-dns'), ms: http.dnsMs },
    { label: t('tools-http-phase-connect'), ms: http.connectMs },
    { label: t('tools-http-phase-tls'), ms: http.tlsMs },
    { label: t('tools-http-phase-wait'), ms: http.firstByteMs },
    { label: t('tools-http-phase-body'), ms: http.bodyMs },
  ];
}

/** What the run measured: the target as typed, and the address used. */
function subject(run: ToolRun): string {
  const r = run.request;
  const typed =
    r.tool === 'dns'
      ? `${r.name} ${r.recordType} @ ${r.server}`
      : r.tool === 'http'
        ? r.url
        : r.tool === 'whoami' || r.tool === 'speed'
          ? ''
          : r.tool === 'tcp'
            ? `${r.target}:${r.port}`
            : r.target;
  const address =
    run.address && r.tool !== 'http' && r.tool !== 'dns' && !typed.startsWith(run.address)
      ? ` (${run.address})`
      : '';
  return `${typed}${address}`.trim();
}

function summaryLines(t: T, s: Summary): string[] {
  return [
    [
      `${t('tools-summary-sent')}: ${s.sent}`,
      `${t('tools-summary-answered')}: ${s.answered}`,
      `${t('tools-summary-lost')}: ${s.lost}`,
      `${t('tools-summary-late')}: ${s.late}`,
      `${t('tools-summary-errors')}: ${s.errors}`,
      `${t('tools-summary-not-measured')}: ${s.notMeasured}`,
    ].join(', '),
    [
      `${t('tools-summary-min')} ${ms(t, s.minMs)}`,
      `${t('tools-summary-avg')} ${ms(t, s.avgMs)}`,
      `${t('tools-summary-max')} ${ms(t, s.maxMs)}`,
      `${t('tools-summary-stdev')} ${ms(t, s.stdevMs)}`,
      `${t('tools-summary-jitter')} ${ms(t, s.jitterMs)}`,
    ].join(', '),
  ];
}

/**
 * The run as plain text for the clipboard. It holds what the run measured, addresses
 * included: the user decides where to paste it.
 */
export function copyText(t: T, run: ToolRun, formatDateTime: (ms: number) => string): string {
  const lines = [
    `Lagtrail · ${toolName(t, run.request.tool)} · ${subject(run)}`.replace(/ · $/, ''),
    `${formatDateTime(run.startedAt)} · ${stateText(t, run.state)}`,
  ];
  if (run.failure) lines.push(failureText(t, run.failure));
  const result = run.result;
  if (!result) return lines.join('\n');
  lines.push('');
  switch (result.tool) {
    case 'ping':
    case 'tcp':
      for (const s of result.samples) {
        const from = s.from && s.from !== result.address ? ` ${s.from}` : '';
        lines.push(`${s.seq}${from}: ${sampleText(t, s)}`);
      }
      lines.push('', ...summaryLines(t, result.summary));
      break;
    case 'trace':
      lines.push(t('tools-trace-rounds', { rounds: result.rounds, planned: result.plannedRounds }));
      for (const h of result.hops) {
        const routers = h.responders.length ? h.responders.join(', ') : t('tools-trace-silent');
        lines.push(
          [
            `${h.ttl}.`,
            routers,
            `${t('tools-col-missing')} ${percent(t, h.missing)}`,
            `${t('tools-col-last')} ${ms(t, h.lastMs)}`,
            `${t('tools-summary-avg')} ${ms(t, h.avgMs)}`,
            `${t('tools-summary-min')} ${ms(t, h.minMs)}`,
            `${t('tools-summary-max')} ${ms(t, h.maxMs)}`,
            verdictText(t, h.verdict),
          ].join('  '),
        );
      }
      break;
    case 'dns':
      lines.push(
        `${t('tools-dns-rcode')}: ${result.rcodeName ?? statusText(t, result)}` +
          (result.rttMs !== null ? ` · ${t('tools-dns-time')}: ${ms(t, result.rttMs)}` : ''),
      );
      for (const [label, records] of [
        [t('tools-dns-answers'), result.answers],
        [t('tools-dns-authority'), result.authority],
        [t('tools-dns-additional'), result.additional],
      ] as const) {
        if (records.length === 0) continue;
        lines.push('', `;; ${label}`);
        for (const r of records) {
          lines.push(`${r.name}\t${r.ttl}\t${r.class}\t${r.recordType}\t${r.data}`);
        }
      }
      break;
    case 'http':
      if (result.status !== null) {
        lines.push(`${t('tools-http-status')}: ${result.version ?? ''} ${result.status}`.trim());
      }
      if (result.error && result.error.kind !== 'cancelled') {
        lines.push(
          t('tools-http-failed', {
            phase: phaseText(t, result.error.phase),
            reason: httpErrorText(t, result.error.kind),
          }),
        );
      }
      for (const phase of httpPhases(t, result)) {
        if (phase.ms !== null) lines.push(`${phase.label}: ${ms(t, phase.ms)}`);
      }
      lines.push(`${t('tools-http-total')}: ${ms(t, result.totalMs)}`);
      if (result.location) lines.push(`${t('tools-http-location')}: ${result.location}`);
      break;
    case 'speed':
      lines.push(...speedLines(t, result));
      break;
    case 'whoami':
      lines.push(`${t('tools-whoami-address')}: ${result.address ?? t('tools-none')}`);
      if (result.origin) {
        const o = result.origin;
        lines.push(`${t('tools-whoami-asn')}: AS${o.asn}`);
        if (o.name) lines.push(`${t('tools-whoami-as-name')}: ${o.name}`);
        lines.push(`${t('tools-whoami-prefix')}: ${o.prefix}`);
        lines.push(`${t('tools-whoami-country')}: ${o.country}`);
      }
      break;
  }
  return lines.join('\n');
}

/** Mbit/s from bits per second. */
export function mbps(t: T, bps: number | null | undefined): string {
  return bps === null || bps === undefined
    ? t('tools-none')
    : t('tools-speed-mbps', { value: Math.round((bps / 1e6) * 10) / 10 });
}

/** Bytes as megabytes. */
export function megabytes(t: T, bytes: number): string {
  return t('tools-speed-mb', { value: Math.round(bytes / 1e5) / 10 });
}

/** A speed test's figures as text (no server name or address: it may be pasted anywhere). */
export function speedLines(t: T, view: SpeedView): string[] {
  const r = view.report;
  const lines = [
    `${t('tools-speed-download')}: ${mbps(t, view.downloadBps)}`,
    `${t('tools-speed-upload')}: ${mbps(t, view.uploadBps)}`,
  ];
  if (!r) return lines;
  lines.push(`${t('tools-speed-idle')}: ${ms(t, r.idle.p50Ms)}`);
  for (const [label, phase] of [
    [t('tools-speed-loaded-download'), r.download],
    [t('tools-speed-loaded-upload'), r.upload],
  ] as const) {
    if (phase) lines.push(`${label}: ${ms(t, phase.latency.p50Ms)} (+${ms(t, phase.increaseMs)})`);
  }
  lines.push(`${t('tools-speed-grade')}: ${r.grade ?? t('tools-none')}`);
  lines.push(`${t('tools-speed-data')}: ${megabytes(t, r.bytes)}`);
  return lines;
}
