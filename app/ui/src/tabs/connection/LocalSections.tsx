// The local connection (DESIGN §7 A1–A5, A7; ADR 010), as `lagtrail local` prints it.

import {
  Accordion,
  Badge,
  Group,
  Paper,
  ScrollArea,
  Stack,
  Switch,
  Table,
  Text,
  Title,
} from '@mantine/core';
import { useState, type ReactNode } from 'react';
import { useI18n, useT } from '../../i18n';
import { Facts } from './Facts';
import { duplexText, kindText, scopeText, sectionText, speedText, value } from './format';
import type {
  Interface,
  InterfaceCounters,
  LocalSnapshot,
  NextHop,
  ProxyServer,
  Section,
} from './types';

type T = ReturnType<typeof useT>;

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Paper withBorder p="md">
      <Title order={3} size="h4" mb="sm">
        {title}
      </Title>
      {children}
    </Paper>
  );
}

/** The value of a section, or why there is none. */
function WithSection<V>({
  section,
  children,
}: {
  section: Section<V>;
  children: (v: V) => ReactNode;
}) {
  const t = useT();
  return section.status === 'ok' ? (
    <>{children(section.value)}</>
  ) : (
    <Text size="sm" c="dimmed">
      {sectionText(t, section)}
    </Text>
  );
}

/** The link works: running, and the media (where reported) is active (`Interface::link_up`). */
export function linkUp(i: Interface): boolean {
  return i.running && i.link.media_active !== false;
}

function hasRoutableAddress(i: Interface): boolean {
  return i.ipv4.length > 0 || i.ipv6.some((a) => !a.link_local);
}

/** Worth showing by default (`Interface::is_relevant` in lagtrail-platform). */
export function isRelevant(i: Interface): boolean {
  switch (i.kind) {
    case 'loopback':
    case 'peer-to-peer':
    case 'bridge':
      return false;
    case 'ethernet':
    case 'wifi':
    case 'cellular':
      return hasRoutableAddress(i) || linkUp(i);
    default:
      return linkUp(i) && hasRoutableAddress(i);
  }
}

function addresses(i: Interface): string[] {
  return [
    ...i.ipv4.map((a) => `${a.address}/${a.prefix_len}`),
    ...i.ipv6.map((a) => `${a.address}/${a.prefix_len}`),
  ];
}

function Interfaces({ snapshot }: { snapshot: LocalSnapshot }) {
  const t = useT();
  const [all, setAll] = useState(false);
  return (
    <Card title={t('connection-interfaces-title')}>
      <WithSection section={snapshot.interfaces}>
        {(interfaces) => {
          const shown = all ? interfaces : interfaces.filter(isRelevant);
          return (
            <Stack gap="sm">
              <Switch
                size="xs"
                checked={all}
                onChange={(event) => setAll(event.currentTarget.checked)}
                label={t('connection-interfaces-all', { count: interfaces.length })}
              />
              <ScrollArea>
                <Table aria-label={t('connection-interfaces-title')} verticalSpacing={6}>
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>{t('connection-interface-name')}</Table.Th>
                      <Table.Th>{t('connection-interface-kind')}</Table.Th>
                      <Table.Th>{t('connection-interface-state')}</Table.Th>
                      <Table.Th>{t('connection-interface-addresses')}</Table.Th>
                      <Table.Th>{t('connection-interface-mac')}</Table.Th>
                      <Table.Th>{t('connection-interface-link')}</Table.Th>
                      <Table.Th>{t('connection-interface-mtu')}</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {shown.map((i) => (
                      <Table.Tr key={i.name}>
                        <Table.Td>
                          <Group gap={6} wrap="nowrap">
                            <Text size="sm" fw={600}>
                              {i.name}
                            </Text>
                            {i.default && (
                              <Badge size="xs" variant="light">
                                {t('connection-interface-primary')}
                              </Badge>
                            )}
                          </Group>
                          {i.display_name && (
                            <Text size="xs" c="dimmed">
                              {i.display_name}
                            </Text>
                          )}
                        </Table.Td>
                        <Table.Td>{kindText(t, i.kind)}</Table.Td>
                        <Table.Td>
                          {linkUp(i)
                            ? t('connection-interface-connected')
                            : t('connection-interface-no-link')}
                        </Table.Td>
                        <Table.Td>
                          {addresses(i).map((a) => (
                            <Text key={a} size="sm" style={{ overflowWrap: 'anywhere' }}>
                              {a}
                            </Text>
                          ))}
                        </Table.Td>
                        <Table.Td>{i.mac ?? '—'}</Table.Td>
                        <Table.Td>
                          {[
                            i.link.transmit_bps ? speedText(t, i.link.transmit_bps) : null,
                            i.link.duplex ? duplexText(t, i.link.duplex) : null,
                          ]
                            .filter(Boolean)
                            .join(', ') || '—'}
                        </Table.Td>
                        <Table.Td>{i.mtu ?? '—'}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            </Stack>
          );
        }}
      </WithSection>
    </Card>
  );
}

function nextHopText(t: T, hop: NextHop): string {
  switch (hop.type) {
    case 'address':
      return hop.value;
    case 'link':
      return t('connection-route-on-link');
    case 'none':
      return t('connection-value-none');
  }
}

function DefaultRoute({ snapshot }: { snapshot: LocalSnapshot }) {
  const t = useT();
  return (
    <Card title={t('connection-route-title')}>
      <WithSection section={snapshot.default_route}>
        {(route) =>
          route === null ? (
            <Text size="sm">{t('connection-route-none')}</Text>
          ) : (
            <Stack gap="xs">
              <Facts
                label={t('connection-route-title')}
                rows={[
                  [
                    t('connection-route-interface'),
                    `${route.interface} (${kindText(t, route.kind)})`,
                  ],
                  [
                    t('connection-route-gateway'),
                    [...route.ipv4_gateways, ...route.ipv6_gateways].join(', ') ||
                      t('connection-route-no-gateway'),
                  ],
                  [
                    t('connection-fp-gateway-mac'),
                    route.gateway_mac ?? t('connection-fp-gateway-mac-hidden'),
                  ],
                ]}
              />
              <WithSection section={snapshot.other_default_routes}>
                {(others) =>
                  others.length > 0 && (
                    <Stack gap={2}>
                      <Text size="sm" fw={600}>
                        {t('connection-route-others')}
                      </Text>
                      {others.map((r) => (
                        <Text size="sm" key={`${r.interface}-${r.destination}`}>
                          {t('connection-route-other', {
                            interface: r.interface ?? '—',
                            gateway: nextHopText(t, r.next_hop),
                          })}
                        </Text>
                      ))}
                    </Stack>
                  )
                }
              </WithSection>
            </Stack>
          )
        }
      </WithSection>
    </Card>
  );
}

function Dns({ snapshot }: { snapshot: LocalSnapshot }) {
  const t = useT();
  return (
    <Card title={t('connection-dns-title')}>
      <WithSection section={snapshot.dns}>
        {(dns) => (
          <ScrollArea>
            <Table aria-label={t('connection-dns-title')} verticalSpacing={6}>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('connection-dns-scope')}</Table.Th>
                  <Table.Th>{t('connection-dns-names')}</Table.Th>
                  <Table.Th>{t('connection-dns-servers')}</Table.Th>
                  <Table.Th>{t('connection-dns-search')}</Table.Th>
                  <Table.Th>{t('connection-dns-interface')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {dns.resolvers
                  .filter((r) => !r.mdns)
                  .map((r, index) => (
                    <Table.Tr key={index}>
                      <Table.Td>{scopeText(t, r.scope)}</Table.Td>
                      <Table.Td>{r.domain ?? t('connection-dns-all-names')}</Table.Td>
                      <Table.Td>{r.nameservers.join(', ') || '—'}</Table.Td>
                      <Table.Td>{r.search_domains.join(', ') || '—'}</Table.Td>
                      <Table.Td>{r.interface ?? '—'}</Table.Td>
                    </Table.Tr>
                  ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
      </WithSection>
    </Card>
  );
}

function server(s: ProxyServer): string {
  return s.port === null ? s.host : `${s.host}:${s.port}`;
}

function VpnProxy({ snapshot }: { snapshot: LocalSnapshot }) {
  const t = useT();
  return (
    <Card title={t('connection-vpn-proxy-title')}>
      <Stack gap="sm">
        <Text size="sm" fw={600}>
          {t('connection-vpn-title')}
        </Text>
        <WithSection section={snapshot.vpn}>
          {(vpn) => (
            <Stack gap={2}>
              {vpn.tunnels.length === 0 && <Text size="sm">{t('connection-vpn-none')}</Text>}
              {vpn.tunnels.map((tunnel) => (
                <Text size="sm" key={tunnel.interface}>
                  {t(
                    tunnel.full_tunnel
                      ? 'connection-vpn-tunnel-full'
                      : 'connection-vpn-tunnel-split',
                    {
                      interface: tunnel.interface,
                      addresses: tunnel.addresses.join(', ') || '—',
                    },
                  )}
                </Text>
              ))}
              {(value(vpn.services) ?? []).map((service) => (
                <Text size="sm" key={service.name}>
                  {t('connection-vpn-service', { name: service.name, status: service.status })}
                </Text>
              ))}
            </Stack>
          )}
        </WithSection>
        <Text size="sm" fw={600}>
          {t('connection-proxy-title')}
        </Text>
        <WithSection section={snapshot.proxy}>
          {(proxy) => {
            const rows: string[] = [];
            if (proxy.http)
              rows.push(
                t('connection-proxy-server', { protocol: 'HTTP', server: server(proxy.http) }),
              );
            if (proxy.https)
              rows.push(
                t('connection-proxy-server', { protocol: 'HTTPS', server: server(proxy.https) }),
              );
            if (proxy.socks)
              rows.push(
                t('connection-proxy-server', { protocol: 'SOCKS', server: server(proxy.socks) }),
              );
            if (proxy.pac_url) rows.push(t('connection-proxy-pac', { url: proxy.pac_url }));
            if (proxy.auto_discovery) rows.push(t('connection-proxy-wpad'));
            if (rows.length === 0) rows.push(t('connection-proxy-none'));
            return (
              <Stack gap={2}>
                {rows.map((row) => (
                  <Text size="sm" key={row}>
                    {row}
                  </Text>
                ))}
              </Stack>
            );
          }}
        </WithSection>
      </Stack>
    </Card>
  );
}

function Routes({ snapshot }: { snapshot: LocalSnapshot }) {
  const t = useT();
  return (
    <WithSection section={snapshot.routes}>
      {(routes) => (
        <ScrollArea>
          <Table aria-label={t('connection-routes-title')} verticalSpacing={4} fz="sm">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t('connection-routes-destination')}</Table.Th>
                <Table.Th>{t('connection-routes-next-hop')}</Table.Th>
                <Table.Th>{t('connection-routes-interface')}</Table.Th>
                <Table.Th>{t('connection-routes-flags')}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {routes.map((r, index) => (
                <Table.Tr key={index}>
                  <Table.Td>
                    {r.default
                      ? t('connection-routes-default')
                      : `${r.destination}/${r.prefix_len}`}
                  </Table.Td>
                  <Table.Td>{nextHopText(t, r.next_hop)}</Table.Td>
                  <Table.Td>{r.interface ?? '—'}</Table.Td>
                  <Table.Td>
                    {[
                      r.scoped && t('connection-routes-scoped'),
                      r.static_route && t('connection-routes-static'),
                      r.dynamic && t('connection-routes-dynamic'),
                      r.reject && t('connection-routes-reject'),
                    ]
                      .filter(Boolean)
                      .join(', ')}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      )}
    </WithSection>
  );
}

function Counters({ snapshot, relevant }: { snapshot: LocalSnapshot; relevant: Set<string> }) {
  const t = useT();
  const { language } = useI18n();
  const numbers = new Intl.NumberFormat(language);
  const count = (n: number | null) => (n === null ? '—' : numbers.format(n));
  /** Packets where the OS counts them, else bytes (Windows, Linux until S23, S24). */
  const traffic = (packets: number | null, bytes: number | null) =>
    packets !== null
      ? count(packets)
      : bytes !== null
        ? t('connection-counters-bytes', { bytes: count(bytes) })
        : '—';
  return (
    <Stack gap="sm">
      <WithSection section={snapshot.counters}>
        {(counters) => (
          <ScrollArea>
            <Table aria-label={t('connection-counters-title')} verticalSpacing={4} fz="sm">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('connection-interface-name')}</Table.Th>
                  <Table.Th>{t('connection-counters-received')}</Table.Th>
                  <Table.Th>{t('connection-counters-sent')}</Table.Th>
                  <Table.Th>{t('connection-counters-errors')}</Table.Th>
                  <Table.Th>{t('connection-counters-drops')}</Table.Th>
                  <Table.Th>{t('connection-counters-collisions')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {counters
                  .filter((c: InterfaceCounters) => relevant.has(c.interface))
                  .map((c) => (
                    <Table.Tr key={c.interface}>
                      <Table.Td>{c.interface}</Table.Td>
                      <Table.Td>{traffic(c.rx_packets, c.rx_bytes)}</Table.Td>
                      <Table.Td>{traffic(c.tx_packets, c.tx_bytes)}</Table.Td>
                      <Table.Td>
                        {count(c.rx_errors)} / {count(c.tx_errors)}
                      </Table.Td>
                      <Table.Td>
                        {count(c.rx_drops)} / {count(c.tx_drops)}
                      </Table.Td>
                      <Table.Td>{count(c.collisions)}</Table.Td>
                    </Table.Tr>
                  ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        )}
      </WithSection>
      <Text size="xs" c="dimmed">
        {t('connection-counters-note')}
      </Text>
      <Text size="sm" fw={600}>
        {t('connection-stack-title')}
      </Text>
      <WithSection section={snapshot.stack}>
        {(stack) => (
          <Stack gap={2}>
            <Text size="sm">
              {t('connection-stack-udp', {
                noSocket: stack.udp.no_socket,
                full: stack.udp.socket_buffer_full,
              })}
            </Text>
            <Text size="sm">
              {stack.tcp
                ? t('connection-stack-tcp', {
                    sent: stack.tcp.data_segments_sent,
                    retransmitted: stack.tcp.data_segments_retransmitted,
                    timeouts: stack.tcp.retransmit_timeouts,
                  })
                : t('connection-stack-tcp-hidden')}
            </Text>
          </Stack>
        )}
      </WithSection>
    </Stack>
  );
}

/** Long lists, folded by default. */
function Details({ snapshot }: { snapshot: LocalSnapshot }) {
  const t = useT();
  const routes = value(snapshot.routes);
  const relevant = new Set(
    (value(snapshot.interfaces) ?? []).filter(isRelevant).map((i) => i.name),
  );
  return (
    <Paper withBorder>
      <Accordion multiple variant="default">
        <Accordion.Item value="routes">
          <Accordion.Control>
            {routes
              ? t('connection-routes-title-count', { count: routes.length })
              : t('connection-routes-title')}
          </Accordion.Control>
          <Accordion.Panel>
            <Routes snapshot={snapshot} />
          </Accordion.Panel>
        </Accordion.Item>
        <Accordion.Item value="counters">
          <Accordion.Control>{t('connection-counters-title')}</Accordion.Control>
          <Accordion.Panel>
            <Counters snapshot={snapshot} relevant={relevant} />
          </Accordion.Panel>
        </Accordion.Item>
      </Accordion>
    </Paper>
  );
}

export function LocalSections({ snapshot }: { snapshot: LocalSnapshot }) {
  return (
    <>
      <Interfaces snapshot={snapshot} />
      <DefaultRoute snapshot={snapshot} />
      <Dns snapshot={snapshot} />
      <VpnProxy snapshot={snapshot} />
      <Details snapshot={snapshot} />
    </>
  );
}
