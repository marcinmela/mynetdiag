// Alert rules in the Monitors tab and the chart export menu (S17, ADR 022), on a fake backend.
// Documentation addresses only (RFC 5737).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { fakeBackend, type FakeBackend } from '../../api';
import type { CatalogSource } from '../../i18n';
import { bundledCatalog } from '../../i18n/bundled';
import { Root } from '../../Root';
import { ruleSummary } from './format';
import { useMonitorsStore } from './store';
import type { AlertRuleView, MonitorsStatus, MonitorView } from './types';

const source = (locales = ['en-US']): CatalogSource => ({
  kind: 'bundled',
  load: () => Promise.resolve(bundledCatalog(locales)),
});

const NOW = Date.now();

const monitors: MonitorView[] = [
  {
    id: 1,
    name: '',
    kind: 'dns',
    config: { kind: 'dns', server: '192.0.2.53', name: 'example.com' },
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
  storage: { samples: 0, aggregates: 0, gaps: 0, networks: 1, bytes: 1_000_000 },
  synthetic: false,
};

const raised: AlertRuleView = {
  id: 7,
  monitorId: 1,
  metric: 'failures',
  threshold: 5,
  triggerMin: 3,
  clearMin: 5,
  notify: true,
  diagnose: false,
  enabled: true,
  phase: 'raised',
  since: NOW - 600_000,
  peak: 45,
};

/** An empty series in the binary layout (ADR 019): raw, no rows. */
function emptySeries(): ArrayBuffer {
  const buffer = new ArrayBuffer(8);
  const view = new DataView(buffer);
  view.setUint8(0, 1);
  view.setUint8(1, 0);
  view.setUint16(2, 5, true);
  view.setUint32(4, 0, true);
  return buffer;
}

function backendWith(
  rules: AlertRuleView[],
  handlers: Record<string, (a: Record<string, unknown>) => unknown> = {},
) {
  return fakeBackend({
    monitors_list: () => monitors,
    monitors_status: () => status,
    monitors_series: () => emptySeries(),
    monitors_gaps: () => [],
    monitors_alert_rules: () => rules,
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
  useMonitorsStore.setState({
    selected: null,
    range: '6h',
    editing: { mode: 'none' },
    showMax: false,
  });
});

describe('alerts in the Monitors tab', () => {
  it('shows a raised alert as the list state and the rule in the editor', async () => {
    render(<Root source={source()} backend={backendWith([raised])} />);
    await openMonitors();
    const table = await screen.findByRole('table');
    const row = within(table).getAllByRole('row')[1]!;
    expect(await within(row).findByText('Alert')).toBeTruthy();
    // Mockup 03's row.
    expect(
      await screen.findByText(
        'Timeouts and errors > 5 % for 3 min → system notification (clears after 5 min)',
      ),
    ).toBeTruthy();
    expect(screen.getByText(/^Since /)).toBeTruthy();
  });

  it('adds mockup 03’s rule by default and shows a refusal at its field', async () => {
    const backend = backendWith([], {
      monitors_save_alert_rule: () => {
        throw { code: 'alert-invalid', detail: 'minutes' };
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Add alert' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save alert' }));
    await waitFor(() => expect(called(backend, 'monitors_save_alert_rule')).toHaveLength(1));
    expect(called(backend, 'monitors_save_alert_rule')[0]!.args).toEqual({
      rule: {
        id: null,
        monitorId: 1,
        metric: 'failures',
        threshold: 5,
        triggerMin: 3,
        clearMin: 5,
        notify: true,
        diagnose: false,
        enabled: true,
      },
    });
    expect(await screen.findByText('Enter 1 to 120 minutes.')).toBeTruthy();
  });

  it('deletes a rule and reads the rules again when an alert changes', async () => {
    let rules = [raised];
    const backend = backendWith([], {
      monitors_alert_rules: () => rules,
      monitors_delete_alert_rule: () => {
        rules = [];
        return true;
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Delete alert' }));
    await waitFor(() => expect(called(backend, 'monitors_delete_alert_rule')).toHaveLength(1));
    expect(await screen.findByText(/^No alerts\./)).toBeTruthy();
    const before = called(backend, 'monitors_alert_rules').length;
    backend.emit({ kind: 'alertChanged', ruleId: 7, monitorId: 1, raised: true });
    await waitFor(() =>
      expect(called(backend, 'monitors_alert_rules').length).toBeGreaterThan(before),
    );
  });

  it('exports what the chart shows through Rust', async () => {
    const backend = backendWith([], {
      export_data: () => ({ fileName: 'lagtrail-samples.csv', records: 42, bytes: 1000 }),
    });
    render(<Root source={source()} backend={backend} />);
    await openMonitors();
    fireEvent.click(await screen.findByRole('button', { name: 'Export the latency chart' }));
    fireEvent.click(await screen.findByText('Data (CSV for spreadsheets)'));
    await waitFor(() => expect(called(backend, 'export_data')).toHaveLength(1));
    const request = called(backend, 'export_data')[0]!.args.request as Record<string, unknown>;
    expect(request.contents).toBe('monitorData');
    expect(request.format).toBe('csv');
    expect(request.monitors).toEqual([{ id: 1, name: 'DNS 192.0.2.53' }]);
    expect((request.to as number) - (request.from as number)).toBe(6 * 3_600_000);
    expect(await screen.findByText('Saved lagtrail-samples.csv (42 rows).')).toBeTruthy();
  });

  it('summarises a rule in Polish', async () => {
    render(
      <Root source={source(['pl-PL'])} backend={backendWith([{ ...raised, diagnose: true }])} />,
    );
    const nav = await screen.findByRole('navigation');
    fireEvent.click(within(nav).getByRole('button', { name: 'Monitory' }));
    expect(
      await screen.findByText(
        'Przekroczenia czasu i błędy > 5 % przez 3 min → powiadomienie systemowe, pełna diagnostyka (wyłącza się po 5 min)',
      ),
    ).toBeTruthy();
    expect(typeof ruleSummary).toBe('function');
  });
});
