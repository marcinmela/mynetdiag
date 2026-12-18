import { Button, Checkbox, Group, Popover, Stack, Text, UnstyledButton } from '@mantine/core';
import { IconCamera } from '@tabler/icons-react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { errorText, useBackend } from '../../api';
import { useFormatDateTime, useT } from '../../i18n';
import { useShellStore } from '../../state/shellStore';
import { TABS } from '../../tabs/registry';
import { addStamp, maskPage, nextPaint, visibleRect } from './capture';
import { useCaptureStore } from './captureStore';
import type { Saved } from './ExportMenu';

interface Captured {
  png: string;
  width: number;
  height: number;
}

/** The current network's name, if the Overview knows it (read only for the stamp). */
interface OverviewNetwork {
  network?: { label?: string | null } | null;
}

/**
 * "Screenshot of this tab" at the bottom of the sidebar (DESIGN §12.3): the visible tab as one
 * image with the date, the network's name and "Lagtrail", optionally with addresses hidden.
 */
export function CaptureButton() {
  const t = useT();
  const formatTime = useFormatDateTime();
  const backend = useBackend();
  const client = useQueryClient();
  const activeTab = useShellStore((s) => s.activeTab);
  const setMasking = useCaptureStore((s) => s.setMasking);
  const [opened, setOpened] = useState(false);
  const [hide, setHide] = useState(true);
  const [message, setMessage] = useState<string | null>(null);

  const capture = useMutation({
    mutationFn: async (target: 'file' | 'clipboard') => {
      const root = document.querySelector<HTMLElement>('[data-capture-root]');
      if (!root) throw { code: 'not-supported' };
      const summary = await client
        .fetchQuery({
          queryKey: ['overview', 'summary'],
          queryFn: () => backend.invoke<OverviewNetwork>('overview_summary'),
          staleTime: 60_000,
        })
        .catch(() => null);
      const label = summary?.network?.label ?? null;
      const tab = TABS.find((x) => x.id === activeTab);
      const restore: (() => void)[] = [];
      let shot: Captured;
      try {
        if (hide) setMasking(true);
        await nextPaint();
        const rect = visibleRect(root);
        restore.push(
          addStamp(rect, {
            title: [
              tab ? t(tab.labelId) : '',
              t('shell-capture-watermark', { date: formatTime(Date.now()) }),
            ]
              .filter(Boolean)
              .join(' · '),
            network: label ? t('shell-capture-network', { network: label }) : null,
          }),
        );
        if (hide) restore.push(maskPage(root));
        await nextPaint();
        shot = await backend.invoke<Captured>('export_capture', { rect });
      } finally {
        // The page is put back before the save dialog opens.
        for (const undo of restore.reverse()) undo();
        setMasking(false);
      }
      if (target === 'clipboard') {
        await backend.invoke<null>('export_copy_image', { png: shot.png });
        return { shot, saved: null };
      }
      const saved = await backend.invoke<Saved | null>('export_save_image', {
        image: { name: `screenshot-${activeTab}`, png: shot.png },
      });
      return { shot, saved };
    },
    onSuccess: ({ shot, saved }, target) => {
      if (target === 'clipboard') {
        setMessage(t('shell-capture-copied', { width: shot.width, height: shot.height }));
      } else if (saved) {
        setMessage(t('shell-export-saved', { file: saved.fileName }));
      }
    },
    onError: (error) => setMessage(errorText(t, error)),
  });

  const start = (target: 'file' | 'clipboard') => {
    setOpened(false);
    setMessage(null);
    capture.mutate(target);
  };

  return (
    <Popover opened={opened} onChange={setOpened} position="right-end" withArrow shadow="md">
      <Popover.Target>
        <UnstyledButton
          onClick={() => setOpened((o) => !o)}
          p="sm"
          w="100%"
          aria-label={t('shell-capture')}
          data-capture=""
          disabled={capture.isPending}
        >
          <Group gap="xs" wrap="nowrap">
            <IconCamera size={18} stroke={1.6} />
            <Text size="sm">{t('shell-capture')}</Text>
          </Group>
          {message && (
            <Text size="xs" c="dimmed" mt={4} role="status">
              {message}
            </Text>
          )}
        </UnstyledButton>
      </Popover.Target>
      <Popover.Dropdown maw={300}>
        <Stack gap="xs">
          <Text fw={600} size="sm">
            {t('shell-capture-title')}
          </Text>
          <Checkbox
            label={t('shell-capture-hide')}
            description={t('shell-capture-hide-hint')}
            checked={hide}
            onChange={(e) => setHide(e.currentTarget.checked)}
          />
          <Group gap="xs">
            <Button size="xs" onClick={() => start('file')}>
              {t('shell-capture-save')}
            </Button>
            <Button size="xs" variant="default" onClick={() => start('clipboard')}>
              {t('shell-capture-copy')}
            </Button>
          </Group>
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
