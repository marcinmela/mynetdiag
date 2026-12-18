// What the Diagnostics tab shows of one run: the twin of `commands::diagnostics::view` (Rust,
// ADR 017). `demo-view.json` is that type serialized from the S10 fixture; a Rust test keeps it
// current and the tests here render it, so the two stay in step.
import type { OutcomeKind, RunId } from '../../api';

/** `lagtrail_diagnosis::Level`. */
export type Level = 'certain' | 'strong' | 'circumstantial' | 'cannot_determine';

/** `lagtrail_diagnosis::Segment`. */
export type Segment =
  'computer' | 'local_link' | 'router_lan' | 'router_wan_nat' | 'isp' | 'internet' | 'services';

/** `lagtrail_diagnosis::Kind`. */
export type FindingKind = 'problem' | 'location' | 'note' | 'warning' | 'healthy';

/** `view::Arg`: counts as numbers, everything else formatted. */
export type Arg = number | string;

/** `view::EvidenceView`. */
export interface Evidence {
  factId: string;
  value: Arg;
  step: number | null;
}

/** `view::NextView`. */
export interface NextStep {
  next: string;
  textId: string;
  experiment: boolean;
}

/** `view::FindingView`. Message ids come from Rust (`lagtrail_diagnosis::messages`). */
export interface FindingView {
  id: string;
  kind: FindingKind;
  level: Level;
  titleId: string;
  detailId: string;
  levelId: string;
  suspects: Segment[];
  suspectIds: string[];
  cleared: Segment[];
  clearedIds: string[];
  next: NextStep[];
  evidence: Evidence[];
}

/** `view::SegmentRow`. */
export interface SegmentRow {
  segment: Segment;
  status: 'suspect' | 'cleared' | 'not_implicated';
  level: Level | null;
  levelId: string | null;
  findingTitleId: string | null;
}

/** `view::WizardStepId`. */
export type WizardStepId =
  'quick_scan' | 'path_segments' | 'flow_test' | 'loss_direction' | 'experiments' | 'isp_report';

/** `view::StepState`. */
export type StepState =
  'done' | 'partial' | 'skipped' | 'failed' | 'not_needed' | 'current' | 'pending';

/** `view::WizardStep`. */
export interface WizardStep {
  id: WizardStepId;
  state: StepState;
}

/** `lagtrail_probe::flow::Attempt`. */
export type Attempt = 'answered' | 'late' | 'lost' | 'rejected' | 'not_measured';

/** `lagtrail_probe::flow::FlowVerdict`. */
export type FlowVerdict = 'alive' | 'dead' | 'mixed' | 'insufficient';

/** `lagtrail_probe::flow::GroupVerdict`. */
export type GroupVerdict =
  'no_loss' | 'random_loss' | 'flow_dependent' | 'all_flows_dead' | 'inconclusive';

/** `view::FlowStatsView`. */
export interface FlowStats {
  flows: number;
  alive: number;
  dead: number;
  mixed: number;
  insufficient: number;
  attempts: number;
  failed: number;
  /** Formatted (`2·10⁻¹⁵`). */
  pValue: string | null;
  verdict: GroupVerdict;
}

/** `view::FlowRow`. */
export interface FlowRow {
  sourcePort: number;
  target: string;
  attempts: Attempt[];
  verdict: FlowVerdict;
}

/** `view::FlowGroupView`. */
export interface FlowGroup {
  protocol: 'dns' | 'udp' | 'tcp' | 'icmp';
  port: number | null;
  targets: string[];
  repetitions: number;
  stats: FlowStats;
  flows: FlowRow[];
}

/** `view::FlowTestView`. */
export interface FlowTest {
  groups: FlowGroup[];
  overall: FlowStats;
  flowDependentGroups: number;
  cancelled: boolean;
  initial: number;
}

/** `lagtrail_probe::dig::Transport`. */
export type DnsTransport = 'udp' | 'tcp' | 'dot' | 'doh' | 'doq';

/** `dns_tests::TransportView`. */
export interface DnsTransportView {
  transport: DnsTransport;
  /** `null`: not measured, or a mixed result. */
  works: boolean | null;
  answered: number;
  attempts: number;
  rttMs: number | null;
}

/** `dns_tests::ServerView`: `null` where a test was not measured. */
export interface DnsServerView {
  address: string;
  /** `router`: the gateway's own resolver when the system does not use it (C7). */
  role: 'system' | 'public' | 'router';
  transports: DnsTransportView[];
  cachedMs: number | null;
  uncachedMs: number | null;
  late: number | null;
  lateSent: number | null;
  identity: 'same' | 'different' | 'plain_failed' | 'undetermined' | null;
  nxdomainRewritten: number | null;
  nxdomainQueries: number | null;
  dnssec: 'validating' | 'not_validating' | 'undetermined' | null;
  large: 'ok' | 'udp_lost' | 'tcp_fallback_broken' | 'undetermined' | null;
}

/** `dns_tests::DnsTestsView`. */
export interface DnsTests {
  servers: DnsServerView[];
}

/** `net_tests::RouterView`: what the router said about itself (C5, C6). */
export interface NetRouterView {
  /** Manufacturer and model as the router names itself (UPnP). */
  model: string | null;
  upnp: boolean;
  natpmp: boolean;
  pcp: boolean;
  /** `shared`: 100.64.0.0/10 (carrier-grade NAT); `private`: a second NAT. */
  wan: 'public' | 'shared' | 'private' | null;
  uptimeS: number | null;
}

/** `net_tests::NetTestsView`, the Full diagnostics' network tests (S21 part 2). */
export interface NetTests {
  router: NetRouterView | null;
  /** F5. */
  https: { url: string; ok: boolean; certificateRejected: boolean; totalMs: number }[];
  /** D7. */
  largeTransfer: 'ok' | 'stalled' | 'undetermined' | null;
  /** G4. */
  captive: 'open' | 'portal' | 'undetermined' | null;
  /** F6. */
  quic: { target: string; ok: boolean; handshakeMs: number | null }[];
  /** F7. */
  ports: { target: string; state: 'open' | 'closed' | 'filtered' | 'not_measured' }[];
  /** D9. `false`: no IPv6 route, nothing was tried. */
  ipv6Route: boolean | null;
  ipv6: {
    sent: number;
    v4Answered: number;
    v6Answered: number;
    v4Ms: number | null;
    v6Ms: number | null;
  } | null;
}

/** `lagtrail_platform::local::interfaces::InterfaceKind`. */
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

/** `view::DiagnosticsView`. */
export interface DiagnosticsView {
  /** `null` in demo mode. */
  runId: RunId | null;
  demo: boolean;
  /** Unix milliseconds. */
  started: number;
  durationMs: number | null;
  outcome: OutcomeKind | null;
  interface: { name: string; kind: InterfaceKind } | null;
  probesSent: number | null;
  fingerprint: 'match' | 'changed' | 'not_checked';
  wizard: WizardStep[];
  segments: SegmentRow[];
  flowTest: FlowTest | null;
  /** The Full diagnostics' DNS tests (S21); `null` for a Quick scan. */
  dnsTests: DnsTests | null;
  /** The Full diagnostics' network tests (S21 part 2); `null` for a Quick scan. */
  netTests: NetTests | null;
  main: FindingView | null;
  problems: FindingView[];
  locations: FindingView[];
  warnings: FindingView[];
  notes: FindingView[];
  nextSteps: NextStep[];
  /** Arguments of the finding texts. */
  args: Record<string, Arg>;
}
