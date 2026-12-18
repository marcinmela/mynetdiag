import { Anchor, Box, Button, Group, Paper, Stack, Text, Title } from '@mantine/core';
import { IconPlayerPlay } from '@tabler/icons-react';
import { errorText } from '../../api';
import { useT } from '../../i18n';
import { useStartScan } from '../../state/queries';
import { useScanStore } from '../../state/scanStore';
import { useShellStore } from '../../state/shellStore';
import { findingColor, outcomeText, useFormatEventTime } from './format';
import type { EventItem } from './types';

function eventColor(event: EventItem): string {
  if (event.finding) return findingColor(event.finding.kind);
  return event.outcome === null ? 'blue' : 'gray';
}

/** Recent scans (until S17 adds the event table) and the button that runs one. */
export function EventsPanel({ events }: { events: EventItem[] }) {
  const t = useT();
  const formatTime = useFormatEventTime();
  const navigate = useShellStore((s) => s.navigate);
  const running = useScanStore((s) => s.running);
  const start = useStartScan();

  return (
    <Paper withBorder p="md" h="100%">
      <Stack h="100%" justify="space-between" gap="md">
        <Stack gap="sm">
          <Group justify="space-between">
            <Title order={3} size="h5">
              {t('overview-events-title')}
            </Title>
            <Anchor component="button" size="xs" onClick={() => navigate('diagnostics')}>
              {t('overview-events-all')}
            </Anchor>
          </Group>
          {events.length === 0 && (
            <Text size="sm" c="dimmed">
              {t('overview-events-empty')}
            </Text>
          )}
          <Stack gap="xs" component="ul" m={0} p={0} style={{ listStyle: 'none' }}>
            {events.map((event) => (
              <Group key={event.runId} component="li" gap="xs" wrap="nowrap" align="flex-start">
                <Box
                  w={10}
                  h={10}
                  mt={5}
                  style={{ borderRadius: '50%', flexShrink: 0 }}
                  bg={`var(--mantine-color-${eventColor(event)}-6)`}
                />
                <Text size="xs" c="dimmed" fw={600} w={64} style={{ flexShrink: 0 }} mt={1}>
                  {formatTime(event.started)}
                </Text>
                <Text size="sm">
                  {t('overview-event-scan', {
                    // Message ids come from Rust (lagtrail_diagnosis::messages), as literals there.
                    result: event.finding?.titleId
                      ? t(event.finding.titleId)
                      : outcomeText(t, event.outcome),
                  })}
                </Text>
              </Group>
            ))}
          </Stack>
        </Stack>
        <Stack gap="xs">
          {start.isError && !running && (
            <Text size="xs" c="red" role="alert">
              {errorText(t, start.error)}
            </Text>
          )}
          <Button
            fullWidth
            leftSection={<IconPlayerPlay size={16} />}
            disabled={running !== null}
            loading={start.isPending}
            onClick={() => start.mutate(undefined, { onSuccess: () => navigate('diagnostics') })}
          >
            {running ? t('overview-scan-running') : t('overview-run-diagnostics')}
          </Button>
        </Stack>
      </Stack>
    </Paper>
  );
}
