// The Tools tab on a fake backend (ADR 018). Every address here is a documentation address
// (RFC 5737, RFC 3849); copied results in tests and docs must stay that way.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fakeBackend, type FakeBackend } from '../../api';
import type { CatalogSource } from '../../i18n';
import { bundledCatalog } from '../../i18n/bundled';
import { Root } from '../../Root';
import { DEFAULT_FORMS, useToolsStore } from './store';
import type { Sample, Summary, ToolRequest, ToolResult, ToolRun } from './types';

const source = (locales = ['en-US']): CatalogSource => ({
  kind: 'bundled',
  load: () => Promise.resolve(bundledCatalog(locales)),
});

const writeText = vi.fn<(text: string) => Promise<void>>(() => Promise.resolve());

beforeEach(() => {
  useToolsStore.setState({ tool: 'ping', forms: DEFAULT_FORMS, runs: {} });
  writeText.mockClear();
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
});

async function openTools(tool?: string) {
  const nav = await screen.findByRole('navigation');
  fireEvent.click(within(nav).getByRole('button', { name: 'Tools' }));
  if (tool) fireEvent.click(await screen.findByRole('tab', { name: tool }));
}

function called(backend: FakeBackend, command: string) {
  return backend.calls.filter((c) => c.command === command);
}

const ok = (seq: number, rttMs: number): Sample => ({
  seq,
  status: 'ok',
  rttMs,
  lateMs: null,
  from: '192.0.2.10',
});

const summary = (over: Partial<Summary> = {}): Summary => ({
  sent: 0,
  answered: 0,
  late: 0,
  lost: 0,
  errors: 0,
  notMeasured: 0,
  minMs: null,
  avgMs: null,
  maxMs: null,
  stdevMs: null,
  jitterMs: null,
  ...over,
});

function run(request: ToolRequest, over: Partial<ToolRun> = {}, result?: ToolResult): ToolRun {
  return {
    id: 1,
    request,
    startedAt: Date.UTC(2026, 11, 13, 10, 0),
    finishedAt: null,
    timeLimitMs: 22_000,
    state: 'running',
    failure: null,
    address: '192.0.2.10',
    result: result ?? null,
    ...over,
  };
}

/** A backend whose `tools_run` returns `current.run`. */
function toolBackend(handlers: Record<string, (args: Record<string, unknown>) => unknown> = {}) {
  const current: { run: ToolRun | null } = { run: null };
  const backend = fakeBackend({
    tools_start: () => 1,
    tools_stop: () => true,
    tools_run: () => current.run,
    tools_runs: () => [],
    tools_dns_servers: () => ['192.0.2.53'],
    tools_save_monitor: () => 7,
    ...handlers,
  });
  const update = (next: ToolRun) => {
    current.run = next;
    act(() =>
      backend.emit({ kind: 'toolUpdated', runId: next.id, finished: next.state !== 'running' }),
    );
  };
  return { backend, update };
}

describe('ping', () => {
  it('starts, shows live results, stops, copies and becomes a monitor', async () => {
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools();
    fireEvent.change(screen.getByRole('textbox', { name: 'Host or address' }), {
      target: { value: 'example.com' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    await waitFor(() => expect(called(backend, 'tools_start')).toHaveLength(1));
    const request = called(backend, 'tools_start')[0]!.args.request as ToolRequest;
    expect(request).toEqual({ ...DEFAULT_FORMS.ping, target: 'example.com' });

    const pingRequest = { ...DEFAULT_FORMS.ping, target: 'example.com' };
    update(
      run(
        pingRequest,
        {},
        {
          tool: 'ping',
          address: '192.0.2.10',
          count: 10,
          summary: summary({ sent: 2, answered: 2, minMs: 11.5, avgMs: 12, maxMs: 12.5 }),
          samples: [ok(1, 11.5), ok(2, 12.5)],
        },
      ),
    );
    expect(await screen.findByText('Running…')).toBeTruthy();
    expect(screen.getByText('Stops after 22 s at the latest.')).toBeTruthy();
    expect(screen.getAllByText('12.5 ms').length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: 'Stop' }));
    await waitFor(() => expect(called(backend, 'tools_stop')[0]?.args).toEqual({ id: 1 }));

    update(
      run(
        pingRequest,
        { state: 'stopped', finishedAt: Date.UTC(2026, 11, 13, 10, 1) },
        {
          tool: 'ping',
          address: '192.0.2.10',
          count: 10,
          summary: summary({ sent: 3, answered: 2, lost: 1, minMs: 11.5, avgMs: 12, maxMs: 12.5 }),
          samples: [ok(1, 11.5), ok(2, 12.5), { ...ok(3, 0), status: 'timeout', rttMs: null }],
        },
      ),
    );
    expect(await screen.findByText('Stopped')).toBeTruthy();
    expect(screen.getByText('no answer')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Start' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Copy results' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const text = writeText.mock.calls[0]![0];
    expect(text).toContain('Lagtrail · Ping · example.com (192.0.2.10)');
    expect(text).toContain('Stopped');
    expect(text).toContain('3: no answer');
    expect(text).toContain('Sent: 3, Answered: 2, Lost: 1');

    fireEvent.click(screen.getByRole('button', { name: 'Turn into a monitor' }));
    expect(await screen.findByText(/Saved as monitor 7, paused\./)).toBeTruthy();
    expect(called(backend, 'tools_save_monitor')[0]!.args.request).toEqual(pingRequest);
  });

  it('names the field the core refused and says when too many tools run', async () => {
    let refusal = { code: 'tools-invalid-request', detail: 'target' };
    const { backend } = toolBackend({
      tools_start: () => {
        throw refusal;
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openTools();
    fireEvent.change(screen.getByRole('textbox', { name: 'Host or address' }), {
      target: { value: 'example.com' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    expect(await screen.findByText('Check the field “target”.')).toBeTruthy();
    refusal = { code: 'tools-busy', detail: '' };
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    expect(
      await screen.findByText('Too many tools are running. Stop one and try again.'),
    ).toBeTruthy();
  });

  it('explains a name that does not resolve', async () => {
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools();
    fireEvent.change(screen.getByRole('textbox', { name: 'Host or address' }), {
      target: { value: 'name.invalid' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    await waitFor(() => expect(called(backend, 'tools_start')).toHaveLength(1));
    update(
      run(DEFAULT_FORMS.ping, {
        state: 'failed',
        address: null,
        failure: { code: 'notResolved', detail: '' },
      }),
    );
    expect(await screen.findByText('The name could not be resolved to an address.')).toBeTruthy();
  });

  it('shows a run still measuring after the window reloads', async () => {
    const running = run(
      { ...DEFAULT_FORMS.ping, target: '192.0.2.10' },
      { id: 4 },
      {
        tool: 'ping',
        address: '192.0.2.10',
        count: 10,
        summary: summary({ sent: 1, answered: 1 }),
        samples: [ok(1, 9)],
      },
    );
    const { backend } = toolBackend({ tools_runs: () => [running], tools_run: () => running });
    render(<Root source={source()} backend={backend} />);
    await openTools();
    expect(await screen.findByRole('button', { name: 'Stop' })).toBeTruthy();
    expect(screen.getByText('9 ms')).toBeTruthy();
  });
});

describe('the other tools', () => {
  it('traceroute and MTR list the hops with their assessment', async () => {
    const request: ToolRequest = { ...DEFAULT_FORMS.trace, target: 'example.com', rounds: 60 };
    const result: ToolResult = {
      tool: 'trace',
      address: '192.0.2.10',
      rounds: 12,
      plannedRounds: 60,
      destinationTtl: 3,
      destinationLoss: 0,
      lossFromTtl: null,
      stopped: null,
      hops: [
        {
          ttl: 1,
          sent: 12,
          answered: 12,
          missing: 0,
          responders: ['192.168.50.1'],
          lastMs: 1.2,
          avgMs: 1.4,
          minMs: 1,
          maxMs: 2,
          stdevMs: 0.3,
          verdict: 'responding',
        },
        {
          ttl: 2,
          sent: 12,
          answered: 0,
          missing: 1,
          responders: [],
          lastMs: null,
          avgMs: null,
          minMs: null,
          maxMs: null,
          stdevMs: null,
          verdict: 'silent',
        },
        {
          ttl: 3,
          sent: 12,
          answered: 12,
          missing: 0,
          responders: ['192.0.2.10'],
          lastMs: 14,
          avgMs: 14.2,
          minMs: 13.5,
          maxMs: 15,
          stdevMs: 0.4,
          verdict: 'destination',
        },
      ],
    };
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools('Traceroute / MTR');
    fireEvent.click(screen.getByText('MTR'));
    expect(screen.getByRole('textbox', { name: 'Rounds' })).toBeTruthy();
    fireEvent.change(screen.getByRole('textbox', { name: 'Host or address' }), {
      target: { value: 'example.com' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    await waitFor(() => expect(called(backend, 'tools_start')[0]?.args.request).toEqual(request));
    update(run(request, {}, result));
    const table = await screen.findByRole('table', { name: 'Traceroute / MTR' });
    expect(within(table).getByText('(no answer)')).toBeTruthy();
    expect(within(table).getByText('does not answer (not loss)')).toBeTruthy();
    expect(within(table).getByText('destination')).toBeTruthy();
    expect(screen.getByText(/Round 12 of 60/)).toBeTruthy();
    expect(screen.getByText(/Reached the destination at hop 3\./)).toBeTruthy();
  });

  it('DNS shows every record and offers the system server', async () => {
    const request: ToolRequest = {
      ...DEFAULT_FORMS.dns,
      name: 'example.com',
      recordType: 'MX',
      server: '192.0.2.53',
    };
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools('DNS query');
    fireEvent.change(screen.getByRole('textbox', { name: 'Name' }), {
      target: { value: 'example.com' },
    });
    const server = screen.getByRole('combobox', { name: 'DNS server' });
    fireEvent.click(server);
    expect(await screen.findByText('System: 192.0.2.53')).toBeTruthy();
    fireEvent.change(server, { target: { value: '192.0.2.53' } });
    update(
      run(
        request,
        { state: 'completed' },
        {
          tool: 'dns',
          status: 'ok',
          server: '192.0.2.53',
          name: 'example.com',
          protocol: 'udp',
          rttMs: 18.25,
          connectMs: null,
          rcode: 0,
          rcodeName: 'No Error',
          flags: {
            authoritative: false,
            truncated: false,
            recursionDesired: true,
            recursionAvailable: true,
            authenticData: false,
            checkingDisabled: false,
          },
          answers: [
            {
              name: 'example.com.',
              ttl: 300,
              class: 'IN',
              recordType: 'MX',
              data: '10 mail.example.com.',
            },
          ],
          authority: [],
          additional: [],
          bytes: 64,
          handshakeMs: null,
          tlsVersion: null,
          tlsCipher: null,
          errorDetail: null,
        },
      ),
    );
    // The run shows once the tool knows its id (as after Start).
    act(() => useToolsStore.getState().show('dns', 1));
    const table = await screen.findByRole('table', { name: 'Answer' });
    expect(within(table).getByText('10 mail.example.com.')).toBeTruthy();
    expect(screen.getByText('No Error')).toBeTruthy();
    expect(screen.getByText('18.3 ms')).toBeTruthy();
    expect(screen.getByText('recursion available')).toBeTruthy();
  });

  it('DNS over HTTPS takes a TLS name and a path, and shows the handshake', async () => {
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools('DNS query');
    fireEvent.change(screen.getByRole('textbox', { name: 'Name' }), {
      target: { value: 'example.com' },
    });
    fireEvent.change(screen.getByRole('combobox', { name: 'DNS server' }), {
      target: { value: '192.0.2.53' },
    });
    expect(screen.queryByRole('textbox', { name: /TLS name/ })).toBeNull();
    act(() => useToolsStore.getState().edit('dns', { protocol: 'doh' }));
    fireEvent.change(await screen.findByRole('textbox', { name: /TLS name/ }), {
      target: { value: 'dns.example.com' },
    });
    fireEvent.change(screen.getByRole('textbox', { name: 'Path' }), {
      target: { value: '/resolve' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    await waitFor(() => expect(called(backend, 'tools_start')).toHaveLength(1));
    const request = called(backend, 'tools_start')[0]!.args.request as ToolRequest;
    expect(request).toMatchObject({
      tool: 'dns',
      protocol: 'doh',
      tlsName: 'dns.example.com',
      dohPath: '/resolve',
    });
    update(
      run(
        request,
        { state: 'completed' },
        {
          tool: 'dns',
          status: 'error',
          detail: { code: 'certificate' },
          server: '192.0.2.53',
          name: 'example.com',
          protocol: 'doh',
          rttMs: null,
          connectMs: 4,
          rcode: null,
          rcodeName: null,
          flags: {
            authoritative: false,
            truncated: false,
            recursionDesired: false,
            recursionAvailable: false,
            authenticData: false,
            checkingDisabled: false,
          },
          answers: [],
          authority: [],
          additional: [],
          bytes: 0,
          handshakeMs: null,
          tlsVersion: null,
          tlsCipher: null,
          errorDetail: 'NotValidForName',
        },
      ),
    );
    act(() => useToolsStore.getState().show('dns', 1));
    expect(await screen.findByText('certificate not accepted')).toBeTruthy();
    expect(screen.getByText('NotValidForName')).toBeTruthy();
  });

  it('says why a request cannot become a monitor', async () => {
    const { backend, update } = toolBackend({
      tools_save_monitor: () => {
        throw { code: 'tools-monitor-unsupported', detail: 'dns-server' };
      },
    });
    render(<Root source={source()} backend={backend} />);
    await openTools('DNS query');
    act(() => useToolsStore.getState().show('dns', 1));
    update(
      run(
        { ...DEFAULT_FORMS.dns, name: 'example.com', server: '192.0.2.53:5353', protocol: 'tcp' },
        { state: 'failed', failure: { code: 'interrupted' } },
      ),
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Turn into a monitor' }));
    expect(
      await screen.findByText(/A DNS monitor asks an address on its protocol's port/),
    ).toBeTruthy();
  });

  it('HTTP splits the time into phases and says where a request failed', async () => {
    const request: ToolRequest = { ...DEFAULT_FORMS.http, url: 'https://example.com/' };
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools('HTTP timing');
    // The tool shows the run before its first read returns; the update must not be lost.
    act(() => useToolsStore.getState().show('http', 1));
    update(
      run(
        request,
        { state: 'completed' },
        {
          tool: 'http',
          url: 'https://example.com/',
          error: { phase: 'tls', kind: 'certificate', detail: 'Expired' },
          address: '2001:db8::80',
          port: 443,
          dnsMs: 10,
          connectMs: 20,
          tlsMs: null,
          firstByteMs: null,
          bodyMs: null,
          totalMs: 45,
          tlsVersion: null,
          tlsCipher: null,
          status: null,
          version: null,
          location: null,
          server: null,
          contentType: null,
          contentLength: null,
          bodyBytes: 0,
          bodyTruncated: false,
        },
      ),
    );
    expect(
      await screen.findByText(/Failed during TLS handshake: the certificate was not accepted\./),
    ).toBeTruthy();
    const phases = screen.getByRole('table', { name: 'HTTP timing' });
    expect(within(phases).getByText('20 ms')).toBeTruthy();
    expect(within(phases).getByText('45 ms')).toBeTruthy();
    expect(screen.getByText('[2001:db8::80]:443')).toBeTruthy();
  });

  it('HTTP stopped by the user is shown as stopped, not as a failure', async () => {
    const request: ToolRequest = { ...DEFAULT_FORMS.http, url: 'http://192.0.2.1/' };
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools('HTTP timing');
    act(() => useToolsStore.getState().show('http', 1));
    update(
      run(
        request,
        { state: 'stopped' },
        {
          tool: 'http',
          url: 'http://192.0.2.1/',
          error: { phase: 'connect', kind: 'cancelled', detail: null },
          address: '192.0.2.1',
          port: 80,
          dnsMs: null,
          connectMs: null,
          tlsMs: null,
          firstByteMs: null,
          bodyMs: null,
          totalMs: 2700,
          tlsVersion: null,
          tlsCipher: null,
          status: null,
          version: null,
          location: null,
          server: null,
          contentType: null,
          contentLength: null,
          bodyBytes: 0,
          bodyTruncated: false,
        },
      ),
    );
    expect(await screen.findByText('Stopped')).toBeTruthy();
    expect(screen.queryByText(/Failed during/)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Copy results' }));
    await waitFor(() => expect(writeText).toHaveBeenCalled());
    expect(writeText.mock.calls[0]![0]).not.toContain('Failed during');
  });

  it('"Who is answering me" shows the public address and its network', async () => {
    const { backend, update } = toolBackend();
    render(<Root source={source()} backend={backend} />);
    await openTools('Who is answering me');
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    await waitFor(() =>
      expect(called(backend, 'tools_start')[0]?.args.request).toEqual({ tool: 'whoami' }),
    );
    update(
      run(
        { tool: 'whoami' },
        { state: 'completed', address: null },
        {
          tool: 'whoami',
          address: '203.0.113.7',
          addressLookup: 'found',
          addressStatus: null,
          origin: {
            asn: 64496,
            name: 'EXAMPLENET - ExampleNet, ZZ',
            prefix: '203.0.113.0/24',
            country: 'ZZ',
            registry: 'ripencc',
            otherAsns: [],
          },
          originLookup: 'found',
          originStatus: null,
        },
      ),
    );
    const table = await screen.findByRole('table', { name: 'Who is answering me' });
    expect(within(table).getByText('203.0.113.7')).toBeTruthy();
    expect(within(table).getByText('AS64496')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Copy results' }));
    await waitFor(() => expect(writeText).toHaveBeenCalled());
    expect(writeText.mock.calls[0]![0]).toContain('Network (AS): AS64496');
  });

  it('is translated', async () => {
    const { backend } = toolBackend();
    render(<Root source={source(['pl-PL'])} backend={backend} />);
    const nav = await screen.findByRole('navigation');
    fireEvent.click(within(nav).getByRole('button', { name: 'Narzędzia' }));
    expect(await screen.findByRole('tab', { name: 'Kto mi odpowiada' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Start' })).toBeTruthy();
  });
});
