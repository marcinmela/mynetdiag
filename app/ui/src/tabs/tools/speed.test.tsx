// The speed test in the Tools tab on a fake backend (S22, ADR 027). The acceptance: no test
// starts without consent, and on a metered connection it is off unless allowed for one test.
// Documentation addresses and example.com only.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { fakeBackend } from '../../api';
import type { CatalogSource } from '../../i18n';
import { bundledCatalog } from '../../i18n/bundled';
import { Root } from '../../Root';
import speedTests from '../../../../../fixtures/speed-tests.json';
import type { SpeedReport, SpeedSettingsView, SpeedView } from './speedTypes';
import { DEFAULT_FORMS, useToolsStore } from './store';
import type { ToolRun } from './types';

const source = (): CatalogSource => ({
  kind: 'bundled',
  load: () => Promise.resolve(bundledCatalog(['en-US'])),
});

beforeEach(() => {
  useToolsStore.setState({ tool: 'speed', forms: DEFAULT_FORMS, runs: {} });
});

function settingsView(over: Partial<SpeedSettingsView> = {}): SpeedSettingsView {
  return {
    settings: {
      server: { kind: 'mlab' },
      maxMbPerTest: 500,
      dailyLimitMb: 2000,
      latencyTarget: '1.1.1.1',
    },
    consent: {},
    mlabConsent: false,
    ownConsent: false,
    cloudflareConsent: false,
    usedTodayBytes: 0,
    dailyLimitBytes: 2_000_000_000,
    perTestMb: [10, 5000],
    dailyMb: [10, 50000],
    metered: false,
    ...over,
  };
}

/** A backend with speed settings that change as consents are given. */
function speedBackend(initial: SpeedSettingsView, current: { run: ToolRun | null }) {
  let view = initial;
  return fakeBackend({
    settings_speed: () => view,
    settings_speed_consent: (args) => {
      const given = args.given as boolean;
      view =
        args.server === 'mlab'
          ? { ...view, mlabConsent: given, consent: { mlab: { version: 1, at: 1 } } }
          : { ...view, ownConsent: given };
      return view;
    },
    settings_open_link: () => null,
    tools_speed_start: () => 5,
    tools_speed_tests: () => [],
    tools_run: () => current.run,
    tools_runs: () => [],
    tools_stop: () => true,
    tools_save_monitor: () => 9,
  });
}

async function openSpeed() {
  const nav = await screen.findByRole('navigation');
  fireEvent.click(within(nav).getByRole('button', { name: 'Tools' }));
  fireEvent.click(await screen.findByRole('tab', { name: 'Speed test' }));
}

const startButton = () => screen.getByRole('button', { name: 'Start the speed test' });

describe('speed test', () => {
  it('does not start without consent, and starts once M-Lab consent is given', async () => {
    const current = { run: null as ToolRun | null };
    const backend = speedBackend(settingsView(), current);
    render(<Root source={source()} backend={backend} />);
    await openSpeed();
    // The consent screen says what M-Lab publishes and links to its policy.
    const card = await screen.findByRole('region', { name: 'Before the first speed test' });
    expect(within(card).getByText(/including your public IP address/)).toBeTruthy();
    expect(startButton()).toHaveProperty('disabled', true);
    fireEvent.click(startButton());
    fireEvent.click(within(card).getByRole('button', { name: 'M-Lab privacy policy' }));
    await waitFor(() =>
      expect(backend.calls.some((c) => c.command === 'settings_open_link')).toBe(true),
    );
    expect(backend.calls.some((c) => c.command === 'tools_speed_start')).toBe(false);

    fireEvent.click(within(card).getByRole('button', { name: 'I agree: run tests on M-Lab' }));
    await waitFor(() => expect(startButton()).toHaveProperty('disabled', false));
    expect(backend.calls.find((c) => c.command === 'settings_speed_consent')?.args).toEqual({
      server: 'mlab',
      given: true,
    });
    fireEvent.click(startButton());
    await waitFor(() =>
      expect(backend.calls.find((c) => c.command === 'tools_speed_start')?.args).toEqual({
        allowMetered: false,
      }),
    );
  });

  it('asks a separate consent for Cloudflare, which publishes nothing', async () => {
    const current = { run: null as ToolRun | null };
    const view = settingsView({ mlabConsent: true, ownConsent: true });
    view.settings.server = { kind: 'cloudflare' };
    const backend = speedBackend(view, current);
    render(<Root source={source()} backend={backend} />);
    await openSpeed();
    const card = await screen.findByRole('region', { name: 'Before the first speed test' });
    expect(within(card).getByText(/Lagtrail does not send Cloudflare the results/)).toBeTruthy();
    expect(startButton()).toHaveProperty('disabled', true);
    fireEvent.click(within(card).getByRole('button', { name: 'Cloudflare privacy policy' }));
    await waitFor(() =>
      expect(backend.calls.find((c) => c.command === 'settings_open_link')?.args).toEqual({
        link: 'cloudflare-privacy',
      }),
    );
    expect(backend.calls.some((c) => c.command === 'tools_speed_start')).toBe(false);
  });

  it('is off on a metered connection unless allowed for this one test', async () => {
    const current = { run: null as ToolRun | null };
    const backend = speedBackend(settingsView({ mlabConsent: true, metered: true }), current);
    render(<Root source={source()} backend={backend} />);
    await openSpeed();
    expect(await screen.findByText('Metered connection')).toBeTruthy();
    expect(startButton()).toHaveProperty('disabled', true);
    const allow = screen.getByRole('checkbox', { name: 'Run this one test anyway' });
    expect(allow).toHaveProperty('checked', false);
    fireEvent.click(allow);
    expect(startButton()).toHaveProperty('disabled', false);
    fireEvent.click(startButton());
    await waitFor(() =>
      expect(backend.calls.find((c) => c.command === 'tools_speed_start')?.args).toEqual({
        allowMetered: true,
      }),
    );
    // The permission is for one test: the box is clear again.
    expect(screen.getByRole('checkbox', { name: 'Run this one test anyway' })).toHaveProperty(
      'checked',
      false,
    );
  });

  it('shows the core refusing a metered connection it found at start', async () => {
    const current = { run: null as ToolRun | null };
    const backend = speedBackend(settingsView({ mlabConsent: true, metered: null }), current);
    backend.invoke = ((orig) =>
      function (this: unknown, command: string, args?: Record<string, unknown>) {
        if (command === 'tools_speed_start' && !(args?.allowMetered as boolean)) {
          backend.calls.push({ command, args: args ?? {} });
          return Promise.reject({ code: 'speed-metered', detail: '{"code":"metered"}' });
        }
        return orig.call(backend, command, args);
      })(backend.invoke) as typeof backend.invoke;
    render(<Root source={source()} backend={backend} />);
    await openSpeed();
    await waitFor(() => expect(startButton()).toHaveProperty('disabled', false));
    fireEvent.click(startButton());
    expect(await screen.findByText('Metered connection')).toBeTruthy();
    expect(startButton()).toHaveProperty('disabled', true);
  });

  it('shows a finished test with its grade and findings', async () => {
    const [, report] = (speedTests as unknown as [string, SpeedReport][])[1]!;
    const view: SpeedView = {
      phase: 'upload',
      progress: null,
      downloadBps: report.download!.bps,
      uploadBps: report.upload!.bps,
      samples: report.samples,
      report,
      findings: [
        {
          id: 'bufferbloat',
          kind: 'problem',
          level: 'strong',
          titleId: 'diag-bufferbloat',
          detailId: 'diag-bufferbloat-detail',
          levelId: 'diag-level-strong',
          suspects: ['router_wan_nat', 'isp'],
          suspectIds: ['diag-segment-router-wan-nat', 'diag-segment-isp'],
          cleared: [],
          clearedIds: [],
          next: [{ next: 'enable_sqm', textId: 'diag-next-enable-sqm', experiment: false }],
          evidence: [{ factId: 'diag-fact-load-increase', value: '380 ms', step: null }],
        },
      ],
      args: { load_increase: '380 ms' },
      testId: 3,
    };
    const current = {
      run: {
        id: 5,
        request: { tool: 'speed', allowMetered: false },
        startedAt: 0,
        finishedAt: 1,
        timeLimitMs: 90_000,
        state: 'completed',
        failure: null,
        address: '192.0.2.10',
        result: { tool: 'speed', ...view },
      } as ToolRun,
    };
    useToolsStore.setState({ runs: { speed: 5 } });
    const backend = speedBackend(settingsView({ mlabConsent: true }), current);
    render(<Root source={source()} backend={backend} />);
    await openSpeed();
    expect(await screen.findByLabelText('Bufferbloat grade D')).toBeTruthy();
    expect(screen.getByText('95 Mbit/s')).toBeTruthy();
    expect(screen.getByText('19 Mbit/s')).toBeTruthy();
    expect(screen.getByText('Latency grows under load (bufferbloat)')).toBeTruthy();
    expect(screen.getByText(/380 ms longer than when it was idle/)).toBeTruthy();
    expect(screen.getByText(/smart queue management/)).toBeTruthy();
    // Turn into a monitor: a speed monitor.
    fireEvent.click(screen.getByRole('button', { name: 'Turn into a monitor' }));
    await waitFor(() =>
      expect(backend.calls.find((c) => c.command === 'tools_save_monitor')?.args).toEqual({
        request: { tool: 'speed', allowMetered: false },
      }),
    );
    await act(async () => {});
  });
});
