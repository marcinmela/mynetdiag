import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Grid,
  Group,
  Loader,
  Paper,
  SegmentedControl,
  Stack,
  Text,
  Title,
  Tooltip,
} from '@mantine/core';
import { IconRefresh } from '@tabler/icons-react';
import { errorText } from '../../api';
import { useFormatDateTime, useT } from '../../i18n';
import { useShellStore } from '../../state/shellStore';
import { kindText, speedText } from '../connection/format';
import { ConnectionPath } from './ConnectionPath';
import { EventsPanel } from './EventsPanel';
import { findingColor } from './format';
import { KpiTiles } from './KpiTiles';
import { LatencyChart } from './LatencyChart';
import { useOverviewSummary } from './queries';
import type { OverviewSummary } from './types';

type T = ReturnType<typeof useT>;

/** "Network: “Home” · Cable en5 1 Gb/s · ExampleNet AS64500" (mockup 01). */
function networkText(t: T, summary: OverviewSummary): string {
  const parts: string[] = [];
  if (!summary.recognizable) parts.push(t('overview-network-none'));
  else if (summary.network?.label)
    parts.push(t('overview-network-named', { name: summary.network.label }));
  else parts.push(t('overview-network-unnamed'));
  const link = summary.path.find((n) => n.segment === 'connection');
  if (link?.segment === 'connection' && link.kind) {
    parts.push(
      [kindText(t, link.kind), link.interface, link.speedBps ? speedText(t, link.speedBps) : null]
        .filter(Boolean)
        .join(' '),
    );
  }
  if (summary.origin) {
    parts.push(
      [summary.origin.name, t('overview-as', { asn: String(summary.origin.asn) })]
        .filter(Boolean)
        .join(' '),
    );
  }
  return parts.join(' · ');
}

function Header({
  summary,
  refresh,
  refreshing,
}: {
  summary: OverviewSummary | undefined;
  refresh: () => void;
  refreshing: boolean;
}) {
  const t = useT();
  return (
    <Group justify="space-between" wrap="nowrap">
      <Group gap="sm">
        <Title order={2}>{t('overview-tab')}</Title>
        {summary && (
          <Badge variant="light" color="blue" size="lg" tt="none" fw={500}>
            {networkText(t, summary)}
          </Badge>
        )}
        {summary && (
          <Badge
            variant="light"
            size="lg"
            tt="none"
            fw={500}
            color={summary.main ? findingColor(summary.main.kind) : 'gray'}
          >
            {/* Message ids come from Rust (lagtrail_diagnosis::messages), as literals there. */}
            {summary.main?.titleId ? t(summary.main.titleId) : t('overview-status-no-scan')}
          </Badge>
        )}
      </Group>
      <Tooltip label={t('overview-refresh')}>
        <ActionIcon
          variant="default"
          onClick={refresh}
          loading={refreshing}
          aria-label={t('overview-refresh')}
        >
          <IconRefresh size={16} />
        </ActionIcon>
      </Tooltip>
    </Group>
  );
}

/** Where the numbers come from, and a warning when the scan was made on another network. */
function Source({ summary }: { summary: OverviewSummary }) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const navigate = useShellStore((s) => s.navigate);
  if (!summary.run) {
    return (
      <Alert color="gray" title={t('overview-no-scan-title')}>
        {t('overview-no-scan-body')}
      </Alert>
    );
  }
  return (
    <Stack gap="xs">
      <Text size="sm" c="dimmed">
        {t('overview-source', { time: formatDateTime(summary.run.started) })}
        {summary.recognizable && !summary.network?.label && (
          <>
            {' · '}
            <Anchor component="button" size="sm" onClick={() => navigate('connection')}>
              {t('overview-name-network')}
            </Anchor>
          </>
        )}
      </Text>
      {summary.run.sameNetwork === false && (
        <Alert color="yellow" role="status">
          {t('overview-other-network')}
        </Alert>
      )}
    </Stack>
  );
}

function ChartCard({ summary }: { summary: OverviewSummary }) {
  const t = useT();
  return (
    <Paper withBorder p="md" h="100%">
      <Group justify="space-between" mb="xs" wrap="wrap">
        <Title order={3} size="h5">
          {t('overview-chart-title')}
        </Title>
        <SegmentedControl
          size="xs"
          value="scan"
          aria-label={t('overview-chart-range')}
          data={[
            { value: 'scan', label: t('overview-range-scan') },
            { value: '1h', label: t('overview-range-1h'), disabled: true },
            { value: '6h', label: t('overview-range-6h'), disabled: true },
            { value: '24h', label: t('overview-range-24h'), disabled: true },
            { value: '7d', label: t('overview-range-7d'), disabled: true },
          ]}
        />
      </Group>
      <Text size="xs" c="dimmed" mb="xs">
        {t('overview-range-note')}
      </Text>
      {summary.chart ? (
        <LatencyChart chart={summary.chart} />
      ) : (
        <Text size="sm" c="dimmed" py="xl" ta="center">
          {t('overview-chart-empty')}
        </Text>
      )}
    </Paper>
  );
}

export function OverviewPage() {
  const t = useT();
  const summary = useOverviewSummary();
  const data = summary.data;

  return (
    <Stack gap="md">
      <Header
        summary={data}
        refresh={() => void summary.refetch()}
        refreshing={summary.isFetching}
      />
      {summary.isPending && <Loader size="sm" />}
      {summary.isError && (
        <Alert color="red" role="alert">
          {errorText(t, summary.error)}
        </Alert>
      )}
      {data && (
        <>
          <Source summary={data} />
          <ConnectionPath path={data.path} />
          <KpiTiles path={data.path} />
          <Grid>
            <Grid.Col span={{ base: 12, md: 8 }}>
              <ChartCard summary={data} />
            </Grid.Col>
            <Grid.Col span={{ base: 12, md: 4 }}>
              <EventsPanel events={data.events} />
            </Grid.Col>
          </Grid>
        </>
      )}
    </Stack>
  );
}
