// The Reports tab (S19, ADR 023), rendered from `demo-bundle.json`: a Rust test writes it from an
// evidence bundle of the original session's five runs (synthetic, anonymised), read back with
// `bundle::read`. So "an imported bundle is displayed correctly" is checked on the real bundle
// format.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fakeBackend, type FakeBackend } from '../../api';
import { bundledCatalog } from '../../i18n/bundled';
import type { CatalogSource } from '../../i18n';
import { Root } from '../../Root';
import { useShellStore } from '../../state/shellStore';
import diagnosticsDemoJson from '../diagnostics/demo-view.json';
import { useDiagnosticsStore } from '../diagnostics/store';
import type { DiagnosticsView } from '../diagnostics/types';
import comparisonsDemoJson from '../comparisons/demo-view.json';
import { useComparisonsStore } from '../comparisons/store';
import demoBundleJson from './demo-bundle.json';
import { DEFAULT_ANONYMIZE, useReportsStore } from './store';
import type { ImportedBundle, ReportRequest, ReportView } from './types';

const bundle = demoBundleJson as unknown as ImportedBundle;
const view: ReportView = { document: bundle.document, ticket: bundle.ticket ?? '' };

function source(systemLocales = ['en-US']): CatalogSource {
  return { kind: 'bundled', load: () => Promise.resolve(bundledCatalog(systemLocales)) };
}

async function openTab(name = 'Reports') {
  const nav = await screen.findByRole('navigation');
  fireEvent.click(within(nav).getByRole('button', { name }));
}

function called(backend: FakeBackend, command: string) {
  return backend.calls.filter((c) => c.command === command);
}

function lastRequest(backend: FakeBackend): ReportRequest {
  const calls = called(backend, 'reports_preview');
  return calls[calls.length - 1]!.args.request as ReportRequest;
}

beforeEach(() => {
  useReportsStore.setState({
    source: null,
    language: null,
    anonymize: DEFAULT_ANONYMIZE,
    rawData: false,
    imported: null,
  });
  useDiagnosticsStore.setState({ demo: false, runId: null });
  useComparisonsStore.setState({ demo: false, experimentId: null });
  useShellStore.getState().navigate('overview');
});

afterEach(() => {
  vi.restoreAllMocks();
});

function backendWith(extra: Parameters<typeof fakeBackend>[0] = {}) {
  return fakeBackend({
    comparisons_list: () => [],
    scan_runs: () => [],
    reports_preview: () => view,
    ...extra,
  });
}

describe('a report of your own', () => {
  async function showDemo(): Promise<FakeBackend> {
    const backend = backendWith({ reports_save: () => 'lagtrail-report-2026-12-15.pdf' });
    render(<Root source={source()} backend={backend} />);
    await openTab();
    fireEvent.click(await screen.findByRole('button', { name: 'Show the demo' }));
    await screen.findByRole('article', { name: 'Internet connection report' });
    return backend;
  }

  it('offers the demo when nothing is stored, and previews it', async () => {
    const backend = await showDemo();
    expect(lastRequest(backend)).toMatchObject({
      source: { kind: 'demo' },
      language: 'en',
      anonymize: {
        localAddresses: true,
        macAddresses: true,
        ssid: true,
        publicAddress: false,
      },
      rawData: false,
    });
    const article = screen.getByRole('article', { name: 'Internet connection report' });
    for (const section of ['Summary', 'Environment', 'Evidence', 'Experiments', 'Requests']) {
      expect(within(article).getByRole('region', { name: section })).toBeTruthy();
    }
  });

  it('builds the report again when an option changes', async () => {
    const backend = await showDemo();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Public address' }));
    await waitFor(() => expect(lastRequest(backend).anonymize.publicAddress).toBe(true));
    fireEvent.click(
      screen.getByRole('checkbox', {
        name: 'Add the measured values (an appendix, and the raw data in the bundle)',
      }),
    );
    await waitFor(() => expect(lastRequest(backend).rawData).toBe(true));
  });

  it('copies the ticket text', async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    await showDemo();
    fireEvent.click(screen.getByRole('button', { name: 'Copy report text' }));
    await screen.findByText('Copied. Paste it into the support chat or the ticket form.');
    expect(writeText).toHaveBeenCalledWith(view.ticket);
  });

  it('saves a PDF and the evidence bundle', async () => {
    const backend = await showDemo();
    fireEvent.click(screen.getByRole('button', { name: 'PDF' }));
    await screen.findByText('Saved as lagtrail-report-2026-12-15.pdf.');
    fireEvent.click(screen.getByRole('button', { name: 'Export evidence (.zip)' }));
    await waitFor(() => expect(called(backend, 'reports_save')).toHaveLength(2));
    expect(called(backend, 'reports_save').map((c) => c.args.format)).toEqual(['pdf', 'bundle']);
  });

  it('picks the newest experiment by default', async () => {
    const backend = backendWith({
      comparisons_list: () => [{ id: 3, name: 'Lost DNS', created: 1_796_000_000_000, runs: 5 }],
    });
    render(<Root source={source()} backend={backend} />);
    await openTab();
    await screen.findByRole('article', { name: 'Internet connection report' });
    expect(lastRequest(backend).source).toEqual({ kind: 'experiment', id: 3 });
  });
});

describe('a bundle from someone else', () => {
  it('is shown read-only, as it is', async () => {
    const backend = backendWith({ reports_import: () => bundle });
    render(<Root source={source()} backend={backend} />);
    await openTab();
    fireEvent.click(await screen.findByRole('button', { name: 'Open a bundle…' }));
    await screen.findByText('Bundle from someone else (read-only)');
    expect(
      screen.getByText(/^Made with Lagtrail 0\.1\.0 on .*\. It is shown as it is/),
    ).toBeTruthy();
    expect(
      screen.getByText(
        'Anonymised: Local addresses, MAC addresses, Wi-Fi names (SSID), Public address.',
      ),
    ).toBeTruthy();
    const article = screen.getByRole('article', { name: 'Internet connection report' });
    // The matrix of the five runs, anonymised.
    const matrix = within(article).getByRole('table', { name: 'Experiments' });
    const headers = within(matrix)
      .getAllByRole('columnheader')
      .map((h) => h.textContent);
    expect(headers).toEqual([
      'Test',
      'A · Cable',
      'B · Wi-Fi',
      'C · Other network',
      'D · Wi-Fi',
      'E · Cable',
    ]);
    expect(within(matrix).getByRole('rowheader', { name: 'Gateway · interface' })).toBeTruthy();
    expect(within(matrix).getAllByText('[local-1] · en5')).toHaveLength(2);
    // The main finding with its evidence level.
    const finding = within(article).getByLabelText('Flow-dependent loss');
    expect(within(finding).getByText('certain')).toBeTruthy();
    expect(article.textContent).not.toMatch(/192\.168\.|00:00:5e/);
    // Nothing of your own is built while it is open.
    expect(called(backend, 'reports_preview')).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: 'Close the bundle' }));
    await screen.findByRole('button', { name: 'Show the demo' });
  });

  it('says why a bundle cannot be opened', async () => {
    const backend = backendWith({
      reports_import: () => {
        throw { code: 'reports-bundle-corrupt', detail: 'report.json: does not match' };
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openTab();
    fireEvent.click(await screen.findByRole('button', { name: 'Open a bundle…' }));
    expect((await screen.findByRole('alert')).textContent).toBe(
      'The bundle is damaged: a file is missing or was changed.',
    );
  });

  it('is shown in its own language, with the app in Polish', async () => {
    const backend = backendWith({ reports_import: () => bundle });
    render(<Root source={source(['pl-PL'])} backend={backend} />);
    await openTab('Raporty');
    fireEvent.click(await screen.findByRole('button', { name: 'Otwórz paczkę…' }));
    await screen.findByText('Paczka od innej osoby (tylko do odczytu)');
    expect(screen.getByRole('article', { name: 'Internet connection report' })).toBeTruthy();
  });
});

describe('other tabs open the report', () => {
  it('from the Diagnostics demo', async () => {
    const backend = backendWith({
      diagnostics_demo: () => diagnosticsDemoJson as unknown as DiagnosticsView,
    });
    render(<Root source={source()} backend={backend} />);
    await openTab('Diagnostics');
    fireEvent.click(await screen.findByRole('button', { name: 'Show demo' }));
    const exportButton = await screen.findByRole('button', { name: 'Export evidence (.zip)' });
    await act(async () => {
      fireEvent.click(exportButton);
    });
    expect(useShellStore.getState().activeTab).toBe('reports');
    await screen.findByRole('article', { name: 'Internet connection report' });
    expect(lastRequest(backend).source).toEqual({ kind: 'demo' });
  });

  it('from a stored experiment in Comparisons', async () => {
    const stored = {
      ...comparisonsDemoJson,
      demo: false,
      experiment: { ...comparisonsDemoJson.experiment, id: 3 },
    };
    const backend = backendWith({
      comparisons_list: () => [{ id: 3, name: 'Lost DNS', created: 1_796_000_000_000, runs: 5 }],
      comparisons_view: () => stored,
      comparisons_step: () => null,
    });
    render(<Root source={source()} backend={backend} />);
    await openTab('Comparisons');
    fireEvent.click(await screen.findByRole('button', { name: 'Report for the provider' }));
    await screen.findByRole('article', { name: 'Internet connection report' });
    expect(lastRequest(backend).source).toEqual({ kind: 'experiment', id: 3 });
  });
});
