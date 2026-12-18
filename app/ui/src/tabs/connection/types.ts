// Shapes of the Connection tab's commands (app/src-tauri/src/commands/connection.rs; ADR 016).
// `LocalSnapshot` and `Fingerprint` keep the JSON of `lagtrail local --json` and
// `lagtrail scan --json`, so their keys are snake_case. Each type names its Rust twin.

import type { PermissionState, RunId } from '../../api';

/** `local::Section<T>` (crates/lagtrail-platform). */
export type Section<T> =
  { status: 'ok'; value: T } | { status: 'unsupported' } | { status: 'failed'; error: string };

/** `interfaces::InterfaceKind`. */
export type InterfaceKind =
  | 'ethernet'
  | 'wifi'
  | 'cellular'
  | 'tunnel'
  | 'ppp'
  | 'bridge'
  | 'loopback'
  | 'peer-to-peer'
  | 'other';

/** `interfaces::Duplex`. */
export type Duplex = 'full' | 'half';

/** `interfaces::Interface`. */
export interface Interface {
  index: number;
  name: string;
  display_name: string | null;
  kind: InterfaceKind;
  mac: string | null;
  ipv4: { address: string; prefix_len: number }[];
  ipv6: { address: string; prefix_len: number; link_local: boolean }[];
  up: boolean;
  running: boolean;
  mtu: number | null;
  default: boolean;
  dhcp_v4: boolean | null;
  link: {
    transmit_bps: number | null;
    receive_bps: number | null;
    duplex: Duplex | null;
    media_active: boolean | null;
  };
}

/** `interfaces::DefaultRoute`. */
export interface DefaultRoute {
  interface: string;
  kind: InterfaceKind;
  ipv4_gateways: string[];
  ipv6_gateways: string[];
  gateway_mac: string | null;
}

/** `routes::NextHop`. */
export type NextHop = { type: 'address'; value: string } | { type: 'link' } | { type: 'none' };

/** `routes::Route`. */
export interface Route {
  destination: string;
  prefix_len: number;
  next_hop: NextHop;
  interface: string | null;
  default: boolean;
  scoped: boolean;
  host: boolean;
  static_route: boolean;
  dynamic: boolean;
  reject: boolean;
}

/** `dns::ResolverScope`. */
export type ResolverScope = 'default' | 'supplemental' | 'scoped';

/** `dns::Resolver`. */
export interface Resolver {
  scope: ResolverScope;
  domain: string | null;
  search_domains: string[];
  nameservers: string[];
  interface: string | null;
  port: number | null;
  timeout_s: number | null;
  order: number | null;
  mdns: boolean;
  reachable: boolean | null;
}

/** `dns::DnsConfig`. */
export interface DnsConfig {
  source: 'scutil-dns' | 'netdev';
  resolvers: Resolver[];
}

/** `proxy::ProxyServer`. */
export interface ProxyServer {
  host: string;
  port: number | null;
}

/** `proxy::ProxyConfig`. */
export interface ProxyConfig {
  http: ProxyServer | null;
  https: ProxyServer | null;
  socks: ProxyServer | null;
  pac_url: string | null;
  auto_discovery: boolean;
  exceptions: string[];
  exclude_simple_hostnames: boolean;
}

/** `vpn::VpnState`. */
export interface VpnState {
  tunnels: {
    interface: string;
    addresses: string[];
    routes: number | null;
    full_tunnel: boolean;
  }[];
  full_tunnel: boolean;
  services: Section<{ name: string; kind: string; status: string; connected: boolean }[]>;
}

/** `counters::InterfaceCounters`. */
export interface InterfaceCounters {
  interface: string;
  rx_bytes: number | null;
  tx_bytes: number | null;
  rx_packets: number | null;
  tx_packets: number | null;
  rx_errors: number | null;
  tx_errors: number | null;
  rx_drops: number | null;
  tx_drops: number | null;
  collisions: number | null;
  rx_unknown_protocol: number | null;
}

/** `stack::StackStats`. */
export interface StackStats {
  udp: {
    datagrams_received: number;
    datagrams_sent: number;
    no_socket: number;
    no_socket_broadcast: number;
    socket_buffer_full: number;
    header_errors: number;
    bad_checksum: number;
  };
  tcp: {
    data_segments_sent: number;
    data_segments_retransmitted: number;
    retransmit_timeouts: number;
    connections_dropped: number;
  } | null;
}

/** `local::LocalSnapshot` (only the parts the tab shows). */
export interface LocalSnapshot {
  os: string;
  os_version: string | null;
  taken_at_unix_ms: number;
  interfaces: Section<Interface[]>;
  default_route: Section<DefaultRoute | null>;
  other_default_routes: Section<Route[]>;
  routes: Section<Route[]>;
  dns: Section<DnsConfig>;
  proxy: Section<ProxyConfig>;
  vpn: Section<VpnState>;
  counters: Section<InterfaceCounters[]>;
  stack: Section<StackStats>;
}

/** `fingerprint::Dhcp`. */
export type Dhcp =
  { state: 'server'; address: string } | { state: 'no_lease' } | { state: 'unknown' };

/** `fingerprint::Lookup<T>`. The failure's probe status is not shown. */
export type Lookup<T> =
  | { lookup: 'found'; value: T }
  | { lookup: 'not_found' }
  | { lookup: 'failed' }
  | { lookup: 'skipped' }
  | { lookup: 'disabled' };

/** `fingerprint::AsOrigin`. */
export interface AsOrigin {
  asn: number;
  other_asns: number[];
  prefix: string;
  country: string;
  registry: string;
  name: string | null;
}

/** `fingerprint::Fingerprint`. */
export interface Fingerprint {
  local: {
    interface: { name: string; kind: InterfaceKind } | null;
    gateways: string[];
    gateway_mac: string | null;
    dhcp: Dhcp;
    dns_servers: string[];
    vpn: { active: boolean; full_tunnel: boolean } | null;
    proxy: boolean | null;
    local_network: PermissionState;
  };
  public: {
    address: Lookup<string>;
    origin: Lookup<AsOrigin>;
    first_public_hop: string | null;
  };
}

/** `connection::Measured`. */
export interface Measured {
  runId: RunId;
  /** Unix milliseconds. */
  at: number;
}

/** `connection::NetworkView`. */
export interface NetworkView {
  id: number;
  label: string | null;
  /** Unix milliseconds. */
  firstSeen: number;
  gateway: string | null;
  asn: number | null;
  asName: string | null;
}

/** `connection::ConnectionView`. */
export interface ConnectionView {
  snapshot: LocalSnapshot;
  fingerprint: Fingerprint;
  publicMeasured: Measured | null;
  network: NetworkView | null;
  recognizable: boolean;
}
