// The Connection tab on a fake backend. The snapshot is written by hand with documentation
// addresses and the synthetic LAN placeholders (ADR 007); never paste `lagtrail local --json`.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { fakeBackend, type FakeBackend, type PermissionsStatus } from '../../api';
import type { CatalogSource } from '../../i18n';
import { bundledCatalog } from '../../i18n/bundled';
import { Root } from '../../Root';
import { useShellStore } from '../../state/shellStore';
import type { ConnectionView, Interface, NetworkView } from './types';

function source(systemLocales = ['en-US']): CatalogSource {
  return { kind: 'bundled', load: () => Promise.resolve(bundledCatalog(systemLocales)) };
}

const at = Date.UTC(2026, 11, 13, 9, 30);

function iface(overrides: Partial<Interface>): Interface {
  return {
    index: 1,
    name: 'en0',
    display_name: null,
    kind: 'wifi',
    mac: null,
    ipv4: [],
    ipv6: [],
    up: true,
    running: true,
    mtu: 1500,
    default: false,
    dhcp_v4: null,
    link: { transmit_bps: null, receive_bps: null, duplex: null, media_active: null },
    ...overrides,
  };
}

const view: ConnectionView = {
  snapshot: {
    os: 'macos',
    os_version: '27.0',
    taken_at_unix_ms: at,
    interfaces: {
      status: 'ok',
      value: [
        iface({
          name: 'en9',
          kind: 'ethernet',
          default: true,
          mac: '00:00:5e:00:53:10',
          ipv4: [{ address: '192.168.50.20', prefix_len: 24 }],
          ipv6: [{ address: '2001:db8::20', prefix_len: 64, link_local: false }],
          link: {
            transmit_bps: 1_000_000_000,
            receive_bps: null,
            duplex: 'full',
            media_active: true,
          },
        }),
        iface({ index: 2, name: 'en0', kind: 'wifi', running: false }),
        iface({
          index: 3,
          name: 'lo0',
          kind: 'loopback',
          ipv4: [{ address: '127.0.0.1', prefix_len: 8 }],
        }),
      ],
    },
    default_route: {
      status: 'ok',
      value: {
        interface: 'en9',
        kind: 'ethernet',
        ipv4_gateways: ['192.168.50.1'],
        ipv6_gateways: [],
        gateway_mac: null,
      },
    },
    other_default_routes: { status: 'ok', value: [] },
    routes: {
      status: 'ok',
      value: [
        {
          destination: '0.0.0.0',
          prefix_len: 0,
          next_hop: { type: 'address', value: '192.168.50.1' },
          interface: 'en9',
          default: true,
          scoped: false,
          host: false,
          static_route: true,
          dynamic: false,
          reject: false,
        },
      ],
    },
    dns: {
      status: 'ok',
      value: {
        source: 'scutil-dns',
        resolvers: [
          {
            scope: 'default',
            domain: null,
            search_domains: ['example.com'],
            nameservers: ['192.0.2.1', '192.0.2.2'],
            interface: 'en9',
            port: null,
            timeout_s: null,
            order: 1,
            mdns: false,
            reachable: true,
          },
        ],
      },
    },
    proxy: {
      status: 'ok',
      value: {
        http: null,
        https: null,
        socks: null,
        pac_url: null,
        auto_discovery: false,
        exceptions: [],
        exclude_simple_hostnames: false,
      },
    },
    vpn: {
      status: 'ok',
      value: { tunnels: [], full_tunnel: false, services: { status: 'ok', value: [] } },
    },
    counters: {
      status: 'ok',
      value: [
        {
          interface: 'en9',
          rx_bytes: 1000,
          tx_bytes: 2000,
          rx_packets: 10,
          tx_packets: 20,
          rx_errors: 0,
          tx_errors: 0,
          rx_drops: 0,
          tx_drops: 0,
          collisions: 0,
          rx_unknown_protocol: 0,
        },
      ],
    },
    stack: { status: 'unsupported' },
  },
  fingerprint: {
    local: {
      interface: { name: 'en9', kind: 'ethernet' },
      gateways: ['192.168.50.1'],
      gateway_mac: null,
      dhcp: { state: 'server', address: '192.168.50.1' },
      dns_servers: ['192.0.2.1', '192.0.2.2'],
      vpn: { active: false, full_tunnel: false },
      proxy: false,
      local_network: 'granted',
    },
    public: {
      address: { lookup: 'found', value: '203.0.113.45' },
      origin: {
        lookup: 'found',
        value: {
          asn: 64500,
          other_asns: [],
          prefix: '203.0.113.0/24',
          country: 'ZZ',
          registry: 'example',
          name: 'ExampleNet',
        },
      },
      first_public_hop: '198.51.100.1',
    },
  },
  publicMeasured: { runId: 3, at },
  network: null,
  recognizable: true,
};

const permissions: PermissionsStatus = {
  os: 'macos',
  localNetwork: { state: 'granted', checkedAt: at, source: 'scan' },
  location: 'not-determined',
  icmp: 'granted',
};

function called(backend: FakeBackend, command: string) {
  return backend.calls.filter((c) => c.command === command);
}

function open(backend: FakeBackend, languages = ['en-US']) {
  useShellStore.setState({ activeTab: 'connection' });
  render(<Root source={source(languages)} backend={backend} />);
}

describe('Connection', () => {
  it('shows the fingerprint, the interfaces, DNS and the permissions', async () => {
    const backend = fakeBackend({
      connection_read: () => view,
      connection_networks: () => [],
      permissions_status: () => permissions,
    });
    open(backend);

    const fingerprint = await screen.findByRole('table', { name: 'Network fingerprint' });
    const row = (name: string) => within(fingerprint).getByText(name).closest('tr') as HTMLElement;
    expect(within(row('Interface')).getByText('en9 (Cable)')).toBeTruthy();
    expect(within(row('Gateway')).getByText('192.168.50.1')).toBeTruthy();
    expect(within(row('Gateway MAC')).getByText('not visible (macOS often hides it)')).toBeTruthy();
    expect(within(row('DHCP server')).getByText('192.168.50.1')).toBeTruthy();
    expect(within(row('Public address')).getByText('203.0.113.45')).toBeTruthy();
    expect(
      within(row('Provider (AS)')).getByText('AS64500 · ExampleNet · 203.0.113.0/24 · ZZ'),
    ).toBeTruthy();
    expect(within(row('First public hop')).getByText('198.51.100.1')).toBeTruthy();
    expect(
      screen.getByText(/^Public address, provider and first hop from the scan of/),
    ).toBeTruthy();

    // Only relevant interfaces by default; the switch shows the rest.
    const interfaces = screen.getByRole('table', { name: 'Interfaces' });
    expect(within(interfaces).getByText('en9')).toBeTruthy();
    expect(within(interfaces).getByText('192.168.50.20/24')).toBeTruthy();
    expect(within(interfaces).getByText('1 Gb/s, full duplex')).toBeTruthy();
    expect(within(interfaces).queryByText('lo0')).toBeNull();
    fireEvent.click(screen.getByLabelText('Show all 3 interfaces'));
    expect(within(interfaces).getByText('lo0')).toBeTruthy();

    const dns = screen.getByRole('table', { name: 'DNS' });
    expect(within(dns).getByText('192.0.2.1, 192.0.2.2')).toBeTruthy();
    expect(within(dns).getByText('all names')).toBeTruthy();
    expect(screen.getByText('No VPN tunnel is up.')).toBeTruthy();
    expect(screen.getByText('No proxy is configured.')).toBeTruthy();

    const perms = await screen.findByRole('table', { name: 'Permissions' });
    expect(within(perms).getByText(/^allowed \(checked /)).toBeTruthy();
    expect(within(perms).getByText('not decided yet')).toBeTruthy();
    expect(screen.getByText('No network has a name yet.')).toBeTruthy();
  });

  it('names the current network and lists it', async () => {
    let network: NetworkView | null = null;
    const backend = fakeBackend({
      connection_read: () => ({ ...view, network }),
      connection_networks: () => (network ? [network] : []),
      permissions_status: () => permissions,
      connection_name_network: ({ label }) => {
        network = {
          id: 1,
          label: label as string,
          firstSeen: at,
          gateway: '192.168.50.1',
          asn: 64500,
          asName: 'ExampleNet',
        };
        return network;
      },
    });
    open(backend);

    const field = await screen.findByLabelText('Name');
    fireEvent.change(field, { target: { value: 'Home' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(called(backend, 'connection_name_network')).toHaveLength(1));
    expect(called(backend, 'connection_name_network')[0]!.args).toEqual({ label: 'Home' });

    expect(await screen.findByText('This network: “Home”')).toBeTruthy();
    const list = await screen.findByRole('table', { name: 'Named networks' });
    expect(within(list).getByText('Home')).toBeTruthy();
    expect(within(list).getByText('current')).toBeTruthy();
    expect(within(list).getByText('AS64500 ExampleNet')).toBeTruthy();
  });

  it('renames a stored network', async () => {
    const stored: NetworkView = {
      id: 2,
      label: 'Office',
      firstSeen: at,
      gateway: '10.44.0.1',
      asn: null,
      asName: null,
    };
    const backend = fakeBackend({
      connection_read: () => view,
      connection_networks: () => [stored],
      permissions_status: () => permissions,
      connection_rename_network: () => true,
    });
    open(backend);
    const list = await screen.findByRole('table', { name: 'Named networks' });
    fireEvent.click(within(list).getByRole('button', { name: 'Rename' }));
    fireEvent.change(within(list).getByLabelText('Name'), { target: { value: 'Studio' } });
    fireEvent.click(within(list).getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(called(backend, 'connection_rename_network')[0]?.args).toEqual({
        id: 2,
        label: 'Studio',
      }),
    );
  });

  it('cannot name a network without a gateway', async () => {
    const offline: ConnectionView = {
      ...view,
      recognizable: false,
      publicMeasured: null,
      snapshot: { ...view.snapshot, default_route: { status: 'ok', value: null } },
    };
    open(
      fakeBackend({
        connection_read: () => offline,
        connection_networks: () => [],
        permissions_status: () => permissions,
      }),
    );
    expect(
      await screen.findByText('This network has no gateway, so it cannot be recognized or named.'),
    ).toBeTruthy();
    expect(
      screen.getByText('No default route: the computer is not connected to a network.'),
    ).toBeTruthy();
    expect(screen.queryByLabelText('Name')).toBeNull();
  });

  it('is translated into Polish', async () => {
    open(
      fakeBackend({
        // A section this system does not support (as proxies on Windows and Linux).
        connection_read: () => ({
          ...view,
          snapshot: { ...view.snapshot, proxy: { status: 'unsupported' } },
        }),
        connection_networks: () => [],
        permissions_status: () => permissions,
      }),
      ['pl-PL'],
    );
    expect(await screen.findByRole('table', { name: 'Odcisk sieci' })).toBeTruthy();
    expect(screen.getAllByText('en9 (Kabel)').length).toBeGreaterThan(0);
    expect(screen.getByText('Pokaż wszystkie 3 interfejsy')).toBeTruthy();
    expect(screen.getAllByText('Jeszcze niedostępne w tym systemie.').length).toBeGreaterThan(0);
  });
});
