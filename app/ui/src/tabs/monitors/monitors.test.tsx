// The Monitors tab on a fake backend (S16, ADR 020). Documentation addresses only (RFC 5737).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { fakeBackend, type FakeBackend } from '../../api';
import type { CatalogSource } from '../../i18n';
import { bundledCatalog } from '../../i18n/bundled';
import { Root } from '../../Root';
import { useMonitorsStore } from './store';
import type { MonitorsStatus, MonitorView, Template, TemplatePlanItem } from './types';

const source = (locales = ['en-US']): CatalogSource => ({
  kind: 'bundled',
  load: () => Promise.resolve(bundledCatalog(locales)),
});

const NOW = Date.now();

/** The binary layout of `monitors_series` (ADR 019): 1-minute buckets of a steady monitor. */
function aggregates(from: number, to: number, value: number): ArrayBuffer {
  const rows = Math.floor((to - from) / 60_000);
  const columns = 8;
  const buffer = new ArrayBuffer(8 + columns * rows * 8);
  const view = new DataView(buffer);
  view.setUint8(0, 1);
  view.setUint8(1, 1);
  view.setUint16(2, columns, true);
  view.setUint32(4, rows, true);
  const data = new Float64Array(buffer, 8);
  for (let i = 0; i < rows; i++) {
    data[i] = Math.floor(from / 60_000) * 60_000 + i * 60_000;
    data[rows + i] = 12; // n
    data[4 * rows + i] = value - 1;
    data[5 * rows + i] = value;
    data[6 * rows + i] = value + 1;
    data[7 * rows + i] = value + 4;
  }
  return buffer;
}

const monitors: MonitorView[] = [
  {
    id: 1,
    name: '',
    kind: 'icmp',
    config: { kind: 'icmp', target: 'gateway', count: 1 },
    intervalMs: 5_000,
    enabled: true,
    created: 0,
    updated: 0,
    packetsPerSecond: 0.2,
    last: { t: NOW - 3_000, valueMs: 2.4, status: 'ok', stalled: false },
  },
  {
    id: 2,
    name: 'Office',
    kind: 'tcp',
    config: { kind: 'tcp', target: 'example.com', port: 443 },
    intervalMs: 10_000,
    enabled: false,
    created: 0,
    updated: 0,
    packetsPerSecond: 0.1,
    last: null,
  },
];

const status = (over: Partial<MonitorsStatus> = {}): MonitorsStatus => ({
  scheduler: {
    started: true,
    monitors: 1,
    running: 0,
    paused: null,
    networkId: 1,
    metered: false,
    online: true,
  },
  packetsPerSecond: 0.2,
  budgetPacketsPerSecond: 20,
  storage: { samples: 100, aggregates: 10, gaps: 0, networks: 1, bytes: 38_000_000 },
  synthetic: false,
  ...over,
});

const templates: Template[] = [
  {
    id: 'basic',
    param: null,
    monitors: [
      { config: { kind: 'icmp', target: 'gateway' }, intervalMs: 5_000 },
      { config: { kind: 'icmp', target: '1.1.1.1' }, intervalMs: 5_000 },
    ],
    missing: [],
  },
  {
    id: 'remoteWork',
    param: 'host',
    monitors: [{ config: { kind: 'http', url: 'https://{host}/' }, intervalMs: 60_000 }],
    missing: [],
  },
];

/** A template's monitors with the host filled in, none of them there yet. */
function plan(id: string, param: string | null): TemplatePlanItem[] {
  return templates
    .find((x) => x.id === id)!
    .monitors.map((m) => ({
      config: JSON.parse(JSON.stringify(m.config).replaceAll('{host}', param ?? '')) as never,
      intervalMs: m.intervalMs,
      existing: null,
    }));
}

function backendWith(handlers: Record<string, (args: Record<string, unknown>) => unknown> = {}) {
  return fakeBackend({
    monitors_list: () => monitors,
    monitors_status: () => status(),
    monitors_series: (a) => aggregates(a.from as number, a.to as number, 12),
    monitors_gaps: () => [],
    monitors_templates: () => templates,
    monitors_template_plan: (a) => plan(a.id as string, a.param as string | null),
    ...handlers,
  });
}

function called(backend: FakeBackend, command: string) {
  return backend.calls.filter((c) => c.command === command);
}

async function openMonitors() {
  const nav = await screen.findByRole('navigation');
  fireEvent.click(within(nav).getByRole('button', { name: 'Monitors' }));
}

beforeEach(() => {
  localStorage.removeItem('lagtrail.monitors');
  useMonitorsStore.setState({
    selected: null,
    range: '6h',
    editing: { mode: 'none' },
    showMax: false,
  });
});

describe('Monitors tab', () => {
  it('lists monitors with automatic names, state and the budget, and selects the first', async () => {
    const backend = backendWith();
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    const table = await screen.findByRole('table');
    const rows = within(table).getAllByRole('row');
    expect(within(rows[1]!).getByText('Gateway')).toBeTruthy();
    expect(within(rows[1]!).getByText('ICMP')).toBeTruthy();
    expect(within(rows[1]!).getByText('5 s')).toBeTruthy();
    expect(await within(rows[1]!).findByText('OK')).toBeTruthy();
    expect(within(rows[2]!).getByText('Office')).toBeTruthy();
    expect(within(rows[2]!).getByText('Off')).toBeTruthy();
    expect(screen.getByText(/Total probe budget: 0\.2 packets\/s \(limit 20\/s\)/)).toBeTruthy();
    expect(screen.getByText(/Database: 38 MB/)).toBeTruthy();
    // The first monitor is selected: its charts and settings.
    expect(await screen.findByText('Monitor settings: Gateway')).toBeTruthy();
    expect(screen.getByText('Round-trip time (p10–p90)')).toBeTruthy();
    // Sparklines read the last hour in 1-minute buckets; the chart a 6 h range.
    await waitFor(() => {
      const series = called(backend, 'monitors_series').map((c) => c.args);
      expect(
        series.some(
          (a) => a.resolution === '1m' && (a.to as number) - (a.from as number) === 3_600_000,
        ),
      ).toBe(true);
      expect(
        series.some((a) => a.id === 1 && (a.to as number) - (a.from as number) === 6 * 3_600_000),
      ).toBe(true);
    });
  });

  it('saves a monitor with `enabled` and shows a refusal at its field', async () => {
    const backend = backendWith({
      monitors_update: () => {
        throw { code: 'monitor-invalid', detail: 'interval' };
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByText('Office'));
    expect(await screen.findByText('Monitor settings: Office')).toBeTruthy();
    fireEvent.change(screen.getByRole('textbox', { name: 'Port' }), { target: { value: '8443' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(called(backend, 'monitors_update')).toHaveLength(1));
    expect(called(backend, 'monitors_update')[0]!.args).toEqual({
      id: 2,
      monitor: {
        name: 'Office',
        intervalMs: 10_000,
        config: { kind: 'tcp', target: 'example.com', port: 8443 },
        enabled: false,
      },
    });
    expect(
      await screen.findByText('This interval is too short or too long for this type of monitor.'),
    ).toBeTruthy();
  });

  it('creates a monitor and names the budget refusal', async () => {
    const backend = backendWith({
      monitors_create: () => {
        throw { code: 'monitor-over-budget' };
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Add monitor' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Empty monitor…' }));
    expect(await screen.findByText('New monitor')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Create monitor' }));
    await waitFor(() => expect(called(backend, 'monitors_create')).toHaveLength(1));
    expect(called(backend, 'monitors_create')[0]!.args).toEqual({
      monitor: {
        name: '',
        intervalMs: 5_000,
        config: { kind: 'icmp', target: 'gateway' },
        enabled: true,
      },
    });
    expect(await screen.findByText(/would send more than 20 packets per second/)).toBeTruthy();
  });

  it('adds a template', async () => {
    const backend = backendWith({
      monitors_apply_template: (a) => ({
        created: a.id === 'basic' ? [monitors[0], monitors[0]] : [],
        updated: [],
      }),
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Add monitor' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Basic' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText(/1\.1\.1\.1 · ICMP · 5 s/)).toBeTruthy();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Add these monitors' }));
    expect(await within(dialog).findByText('Added 2 monitors.')).toBeTruthy();
    expect(called(backend, 'monitors_apply_template')[0]!.args).toEqual({
      id: 'basic',
      param: null,
      update: [],
    });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('asks the remote work template for the company host', async () => {
    const backend = backendWith({
      monitors_apply_template: () => ({ created: [], updated: [] }),
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Add monitor' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Remote work' }));
    const remote = await screen.findByRole('dialog');
    const add = await within(remote).findByRole('button', { name: 'Add these monitors' });
    expect(add.hasAttribute('disabled')).toBe(true);
    fireEvent.change(within(remote).getByRole('textbox', { name: /Company host name/ }), {
      target: { value: 'intranet.example.com' },
    });
    expect(within(remote).getByText(/intranet\.example\.com · HTTPS · 1 min/)).toBeTruthy();
    fireEvent.click(add);
    await waitFor(() =>
      expect(called(backend, 'monitors_apply_template')[0]!.args).toEqual({
        id: 'remoteWork',
        param: 'intranet.example.com',
        update: [],
      }),
    );
    expect(await within(remote).findByText('You already have all of these monitors.')).toBeTruthy();
  });

  it('keeps a monitor you already have unless you tick it', async () => {
    const mine: MonitorView = {
      ...monitors[0]!,
      name: 'Router',
      intervalMs: 30_000,
      enabled: false,
    };
    const same: MonitorView = {
      ...monitors[0]!,
      id: 3,
      config: { kind: 'icmp', target: '1.1.1.1' },
    };
    const backend = backendWith({
      monitors_template_plan: () => [
        { config: { kind: 'icmp', target: 'gateway' }, intervalMs: 5_000, existing: mine },
        { config: { kind: 'icmp', target: '1.1.1.1' }, intervalMs: 5_000, existing: same },
      ],
      monitors_apply_template: () => ({
        created: [],
        updated: [{ ...mine, intervalMs: 5_000, enabled: true }],
      }),
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Add monitor' }));
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Basic' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('You have it every 30 s, turned off.')).toBeTruthy();
    expect(within(dialog).getByText('already there')).toBeTruthy();
    const change = within(dialog).getByRole('checkbox', {
      name: 'Change it to every 5 s and turn it on',
    });
    expect((change as HTMLInputElement).checked).toBe(false);
    // Only the monitor that differs offers a choice.
    expect(within(dialog).getAllByRole('checkbox')).toHaveLength(1);
    fireEvent.click(change);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Add these monitors' }));
    expect(await within(dialog).findByText('Changed one existing monitor.')).toBeTruthy();
    expect(called(backend, 'monitors_apply_template')[0]!.args).toEqual({
      id: 'basic',
      param: null,
      update: [1],
    });
  });

  it('remembers the maximum switch', async () => {
    render(<Root source={source()} backend={backendWith()} />);
    await openMonitors();
    const max = await screen.findByRole('switch', { name: 'Maximum' });
    expect((max as HTMLInputElement).checked).toBe(false);
    fireEvent.click(max);
    await waitFor(() => expect((max as HTMLInputElement).checked).toBe(true));
    expect(JSON.parse(localStorage.getItem('lagtrail.monitors')!).state).toEqual({
      showMax: true,
    });
  });

  it('says when the data is synthetic and offers no pause', async () => {
    const backend = backendWith({ monitors_status: () => status({ synthetic: true }) });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    expect(await screen.findByText(/generated week of sample data/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Pause all' })).toBeNull();
  });

  it('pauses and resumes monitoring', async () => {
    let paused = false;
    const backend = backendWith({
      monitors_status: () =>
        status({ scheduler: { ...status().scheduler, paused: paused ? 'paused' : null } }),
      monitors_pause: (a) => {
        paused = a.paused as boolean;
        return null;
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Pause all' }));
    expect(await screen.findByText('Measurements are paused: Paused by you.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Resume' }));
    await waitFor(() =>
      expect(called(backend, 'monitors_pause').map((c) => c.args.paused)).toEqual([true, false]),
    );
  });

  it('shows the tab in Polish', async () => {
    render(<Root source={source(['pl-PL'])} backend={backendWith()} />);
    const nav = await screen.findByRole('navigation');
    fireEvent.click(within(nav).getByRole('button', { name: 'Monitory' }));
    expect(await screen.findByText('Brama')).toBeTruthy();
    expect(await screen.findByText('Ustawienia monitora: Brama')).toBeTruthy();
  });
});
