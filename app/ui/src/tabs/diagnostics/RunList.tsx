import { Alert, Badge, Button, Loader, Paper, Table, Text, Title } from '@mantine/core';
import { errorText, type RunId, type RunListItem } from '../../api';
import { useFormatDateTime, useT } from '../../i18n';
import { useRuns } from '../../state/queries';
import { formatDuration, outcomeText } from './format';

function MainFindingCell({ run }: { run: RunListItem }) {
  const t = useT();
  const finding = run.mainFinding;
  if (!finding?.titleId) return <Text size="sm">—</Text>;
  return (
    <Text size="sm" component="span">
      {/* Message ids come from Rust (lagtrail_diagnosis::messages), as literals there. */}
      {t(finding.titleId)}{' '}
      {finding.levelId && (
        <Badge size="sm" variant="light" color="gray">
          {t(finding.levelId)}
        </Badge>
      )}
    </Text>
  );
}

/** Stored runs, newest first: read from the database, so they survive a restart. */
export function RunList({
  shownId = null,
  onShow,
}: {
  /** The run the tab shows above. */
  shownId?: RunId | null;
  onShow?: (id: RunId) => void;
}) {
  const t = useT();
  const formatDateTime = useFormatDateTime();
  const runs = useRuns();

  return (
    <Paper withBorder p="md">
      <Title order={3} size="h4" mb="sm">
        {t('diagnostics-runs-title')}
      </Title>
      {runs.isPending && <Loader size="sm" />}
      {runs.isError && <Alert color="red">{errorText(t, runs.error)}</Alert>}
      {runs.data?.length === 0 && <Text size="sm">{t('diagnostics-runs-empty')}</Text>}
      {runs.data && runs.data.length > 0 && (
        <Table striped aria-label={t('diagnostics-runs-title')}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t('diagnostics-runs-started')}</Table.Th>
              <Table.Th>{t('diagnostics-runs-duration')}</Table.Th>
              <Table.Th>{t('diagnostics-runs-outcome')}</Table.Th>
              <Table.Th>{t('diagnostics-runs-main-finding')}</Table.Th>
              {onShow && <Table.Th />}
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {runs.data.map((run) => (
              <Table.Tr
                key={run.id}
                aria-current={run.id === shownId ? 'true' : undefined}
                bg={run.id === shownId ? 'var(--mantine-primary-color-light)' : undefined}
              >
                <Table.Td>{formatDateTime(run.started)}</Table.Td>
                <Table.Td>
                  {run.durationMs === null ? '—' : formatDuration(t, run.durationMs)}
                </Table.Td>
                <Table.Td>{outcomeText(t, run.outcome)}</Table.Td>
                <Table.Td>
                  <MainFindingCell run={run} />
                </Table.Td>
                {onShow && (
                  <Table.Td>
                    {run.id !== shownId && (
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        aria-label={t('diagnostics-runs-show-label', {
                          started: formatDateTime(run.started),
                        })}
                        onClick={() => onShow(run.id)}
                      >
                        {t('diagnostics-runs-show')}
                      </Button>
                    )}
                  </Table.Td>
                )}
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Paper>
  );
}
