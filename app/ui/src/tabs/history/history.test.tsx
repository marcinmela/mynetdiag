// The History tab, its calendar and address masking (S17, ADR 022). Synthetic data only:
// documentation addresses (RFC 5737, RFC 3849) and the example MAC range (RFC 7042).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { fakeBackend, type FakeBackend } from '../../api';
import { maskIdentifiers, MASKS, uniqueNames } from '../../components/export/mask';
import type { CatalogSource } from '../../i18n';
import { bundledCatalog } from '../../i18n/bundled';
import { Root } from '../../Root';
import type { MonitorsStatus, MonitorView } from '../monitors/types';
import { fromLocalInput, toLocalInput } from './AnnotationModal';
import { calendarCells, localDay, percentText, summary } from './calendar';
import type { HourView, TimelineEntry } from './types';

const source = (locales = ['en-US']): CatalogSource => ({
  kind: 'bundled',
  load: () => Promise.resolve(bundledCatalog(locales)),
});

const HOUR = 3_600_000;
const NOW = Date.now();

const monitors: MonitorView[] = [
  {
    id: 4,
    name: 'Router DNS',
    kind: 'dns',
    config: { kind: 'dns', server: 'gateway', name: 'example.com' },
    intervalMs: 10_000,
    enabled: true,
    created: 0,
    updated: 0,
    packetsPerSecond: 0.1,
    last: { t: NOW - 3_000, valueMs: 14, status: 'ok', stalled: false },
  },
];

const status: MonitorsStatus = {
  scheduler: {
    started: true,
    monitors: 1,
    running: 0,
    paused: null,
    networkId: 1,
    metered: false,
    online: true,
  },
  packetsPerSecond: 0.1,
  budgetPacketsPerSecond: 20,
  storage: { samples: 0, aggregates: 0, gaps: 0, networks: 1, bytes: 1 },
  synthetic: false,
};

const entries: TimelineEntry[] = [
  {
    kind: 'gap',
    start: NOW - 30 * HOUR,
    end: NOW - 24 * HOUR,
    monitorId: null,
    data: { id: 1, reason: 'sleep' },
  },
  {
    kind: 'alert',
    start: NOW - 5 * HOUR,
    end: NOW - 4 * HOUR,
    monitorId: 4,
    data: { eventId: 9, metric: 'failures', threshold: 5, peak: 83.33, runId: 12 },
  },
  {
    kind: 'public-ip',
    start: NOW - 3 * HOUR,
    end: null,
    monitorId: 5,
    data: { previous: '203.0.113.7', address: '203.0.113.70' },
  },
  {
    kind: 'annotation',
    start: NOW - 2 * HOUR,
    end: null,
    monitorId: null,
    data: { id: 3, text: 'Router restarted' },
  },
];

function backendWith(handlers: Record<string, (a: Record<string, unknown>) => unknown> = {}) {
  return fakeBackend({
    monitors_list: () => monitors,
    monitors_status: () => status,
    history_timeline: () => ({ entries }),
    history_availability: () => [
      { t: NOW - 5 * HOUR, measured: 360, failed: 120 },
      { t: NOW - 2 * HOUR, measured: 360, failed: 0 },
    ],
    ...handlers,
  });
}

function called(backend: FakeBackend, command: string) {
  return backend.calls.filter((c) => c.command === command);
}

async function openHistory(name = 'History and events') {
  const nav = await screen.findByRole('navigation');
  fireEvent.click(within(nav).getByRole('button', { name }));
}

describe('History tab', () => {
  it('shows the timeline newest first and the availability summary', async () => {
    const backend = backendWith();
    render(<Root source={source()} backend={backend} />);
    await openHistory();
    expect(await screen.findByText('Alert: Router DNS')).toBeTruthy();
    expect(screen.getByText('Timeouts and errors above 5 % (worst minute: 83.3 %)')).toBeTruthy();
    expect(screen.getByText('Diagnostics run #12 captured the problem')).toBeTruthy();
    expect(screen.getByText('Public address changed: 203.0.113.7 → 203.0.113.70')).toBeTruthy();
    expect(screen.getByText('The computer was asleep')).toBeTruthy();
    const titles = screen
      .getAllByText(/^(Router restarted|Alert: Router DNS|The computer was asleep)$/)
      .map((e) => e.textContent);
    expect(titles).toEqual(['Router restarted', 'Alert: Router DNS', 'The computer was asleep']);
    // 600 of 720 probes answered.
    expect(
      await screen.findByText(/^83\.3 % of probes answered over 2 measured hours\./),
    ).toBeTruthy();
    // A 7-day range by default.
    const t = called(backend, 'history_timeline')[0]!.args;
    expect((t.to as number) - (t.from as number)).toBe(7 * 24 * HOUR);
  });

  it('filters the timeline by kind', async () => {
    render(<Root source={source()} backend={backendWith()} />);
    await openHistory();
    expect(await screen.findByText('Router restarted')).toBeTruthy();
    fireEvent.click(screen.getByText('Notes (1)'));
    await waitFor(() => expect(screen.queryByText('Router restarted')).toBeNull());
    expect(screen.getByText('Alert: Router DNS')).toBeTruthy();
  });

  it('adds a note and refuses an end before the start', async () => {
    const backend = backendWith({ history_add_annotation: (a) => a });
    render(<Root source={source()} backend={backend} />);
    await openHistory();
    fireEvent.click(await screen.findByRole('button', { name: 'Add note' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Note'), {
      target: { value: 'Technician visited' },
    });
    const start = within(dialog).getByLabelText('When') as HTMLInputElement;
    fireEvent.change(within(dialog).getByLabelText(/^Until/), {
      target: { value: '2000-01-01T00:00' },
    });
    expect(within(dialog).getByText('The end cannot be before the start.')).toBeTruthy();
    fireEvent.change(within(dialog).getByLabelText(/^Until/), { target: { value: '' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save note' }));
    await waitFor(() => expect(called(backend, 'history_add_annotation')).toHaveLength(1));
    expect(called(backend, 'history_add_annotation')[0]!.args).toEqual({
      annotation: { t: fromLocalInput(start.value), end: null, text: 'Technician visited' },
    });
  });

  it('edits and deletes a note', async () => {
    const backend = backendWith({
      history_update_annotation: (a) => a,
      history_delete_annotation: () => true,
    });
    render(<Root source={source()} backend={backend} />);
    await openHistory();
    fireEvent.click(await screen.findByRole('button', { name: 'Change note' }));
    const dialog = await screen.findByRole('dialog');
    expect((within(dialog).getByLabelText('Note') as HTMLTextAreaElement).value).toBe(
      'Router restarted',
    );
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save note' }));
    await waitFor(() => expect(called(backend, 'history_update_annotation')).toHaveLength(1));
    expect(called(backend, 'history_update_annotation')[0]!.args.id).toBe(3);
    fireEvent.click(screen.getByRole('button', { name: 'Delete note' }));
    await waitFor(() =>
      expect(called(backend, 'history_delete_annotation')[0]!.args).toEqual({ id: 3 }),
    );
  });

  it('exports the events through Rust', async () => {
    const backend = backendWith({
      export_data: () => ({ fileName: 'lagtrail-timeline.csv', records: 4, bytes: 400 }),
    });
    render(<Root source={source()} backend={backend} />);
    await openHistory();
    fireEvent.click(await screen.findByRole('button', { name: 'Export history' }));
    fireEvent.click(await screen.findByText('Events (CSV)'));
    await waitFor(() => expect(called(backend, 'export_data')).toHaveLength(1));
    const request = called(backend, 'export_data')[0]!.args.request as Record<string, unknown>;
    expect(request).toMatchObject({ contents: 'timeline', format: 'csv' });
    expect(request.monitors).toEqual([{ id: 4, name: 'Router DNS' }]);
  });

  it('speaks Polish', async () => {
    render(<Root source={source(['pl-PL'])} backend={backendWith()} />);
    await openHistory('Historia i zdarzenia');
    expect(await screen.findByText('Alert: Router DNS')).toBeTruthy();
    expect(
      screen.getByText('Przekroczenia czasu i błędy powyżej 5 % (najgorsza minuta: 83,3 %)'),
    ).toBeTruthy();
    expect(screen.getByText('Komputer był uśpiony')).toBeTruthy();
  });
});

describe('availability calendar', () => {
  it('puts hours on local days and leaves unmeasured hours out', () => {
    const day = localDay(NOW) - 2 * 24 * HOUR;
    const hours: HourView[] = [
      { t: day + 3 * HOUR, measured: 100, failed: 1 },
      { t: day + 27 * HOUR, measured: 100, failed: 50 },
      { t: day + 28 * HOUR, measured: 0, failed: 0 },
      // Outside the range.
      { t: day - 5 * 24 * HOUR, measured: 100, failed: 0 },
    ];
    const calendar = calendarCells(hours, day, day + 3 * 24 * HOUR);
    expect(calendar.days.length).toBeGreaterThanOrEqual(3);
    expect(calendar.cells.map((c) => [c.day, c.hour, c.percent])).toEqual([
      [0, new Date(day + 3 * HOUR).getHours(), 99],
      [1, new Date(day + 27 * HOUR).getHours(), 50],
    ]);
    const total = summary(calendar);
    expect(total.percent).toBeCloseTo(74.5);
    expect(total.hours).toBe(2);
    expect(total.worst?.percent).toBe(50);
    expect(summary(calendarCells([], day, day + HOUR)).percent).toBeNull();
  });

  it('never rounds up to 100 % while something failed', () => {
    expect(percentText(99.96)).toBe(99.9);
    expect(percentText(100)).toBe(100);
  });
});

describe('address masking', () => {
  it('replaces IPv4, IPv6 and MAC addresses and keeps names and times', () => {
    expect(maskIdentifiers('Gateway 192.0.2.1, DNS 198.51.100.53')).toBe(
      `Gateway ${MASKS.ipv4}, DNS ${MASKS.ipv4}`,
    );
    expect(maskIdentifiers('via 2001:db8::1 and 2001:db8:0:1::53%en0')).toBe(
      `via ${MASKS.ipv6} and ${MASKS.ipv6}%en0`,
    );
    expect(maskIdentifiers('2001:0db8:0000:0000:0000:0000:0000:0001')).toBe(MASKS.ipv6);
    expect(maskIdentifiers('MAC 00:00:5e:00:53:01')).toBe(`MAC ${MASKS.mac}`);
    expect(maskIdentifiers('00-00-5E-00-53-AF')).toBe(MASKS.mac);
    const kept = 'example.com at 12:30:45 on 2026-12-15, 99.9 %, v1.2.3';
    expect(maskIdentifiers(kept)).toBe(kept);
  });

  it('numbers names that the mask made equal', () => {
    const masked = ['DNS 192.0.2.53', 'DNS 203.0.113.53', 'DNS routera'].map(maskIdentifiers);
    expect(uniqueNames(masked)).toEqual([
      `DNS ${MASKS.ipv4} (1)`,
      `DNS ${MASKS.ipv4} (2)`,
      'DNS routera',
    ]);
  });

  it('round-trips local times of the note form', () => {
    const ms = new Date(2026, 11, 15, 9, 41).getTime();
    expect(fromLocalInput(toLocalInput(ms))).toBe(ms);
    expect(fromLocalInput('')).toBeNull();
  });
});
