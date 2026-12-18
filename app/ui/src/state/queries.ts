import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  useBackend,
  type LocalNetworkStatus,
  type PermissionsStatus,
  type RunDetail,
  type RunId,
  type RunListItem,
  type SettingsPane,
  type ShellInfo,
} from '../api';

/** Query keys of the shared data. Tabs add their own keys under their tab id. */
export const keys = {
  shellInfo: ['shell', 'info'] as const,
  runs: ['scan', 'runs'] as const,
  run: (id: RunId) => ['scan', 'run', id] as const,
  permissions: ['permissions'] as const,
};

export function useShellInfo() {
  const backend = useBackend();
  return useQuery({
    queryKey: keys.shellInfo,
    queryFn: () => backend.invoke<ShellInfo>('shell_info'),
    staleTime: Infinity,
  });
}

/** Stored runs, newest first. */
export function useRuns(limit = 20) {
  const backend = useBackend();
  return useQuery({
    queryKey: [...keys.runs, limit],
    queryFn: () => backend.invoke<RunListItem[]>('scan_runs', { limit }),
  });
}

export function useRun(id: RunId | null) {
  const backend = useBackend();
  return useQuery({
    queryKey: keys.run(id ?? -1),
    queryFn: () => backend.invoke<RunDetail | null>('scan_run', { id }),
    enabled: id !== null,
    staleTime: Infinity,
  });
}

/** `lagtrail_core::suite::SuiteId`: the Quick scan, or the Full diagnostics (S21). */
export type SuiteId = 'quick_scan' | 'full_diagnostics';

export function useStartScan() {
  const backend = useBackend();
  const client = useQueryClient();
  return useMutation({
    mutationFn: (suite?: SuiteId) =>
      backend.invoke<RunId>('scan_start', suite ? { suite } : undefined),
    onSettled: () => client.invalidateQueries({ queryKey: keys.runs }),
  });
}

export function useCancelScan() {
  const backend = useBackend();
  return useMutation({ mutationFn: () => backend.invoke<boolean>('scan_cancel') });
}

export function usePermissions() {
  const backend = useBackend();
  return useQuery({
    queryKey: keys.permissions,
    queryFn: () => backend.invoke<PermissionsStatus>('permissions_status'),
  });
}

export function useCheckLocalNetwork() {
  const backend = useBackend();
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => backend.invoke<LocalNetworkStatus>('permissions_check_local_network'),
    onSettled: () => client.invalidateQueries({ queryKey: keys.permissions }),
  });
}

export function useRequestLocation() {
  const backend = useBackend();
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => backend.invoke<null>('permissions_request_location'),
    // The answer arrives when the user clicks the system prompt; read the state again after it.
    onSettled: () => client.invalidateQueries({ queryKey: keys.permissions }),
  });
}

export function useOpenSettings() {
  const backend = useBackend();
  return useMutation({
    mutationFn: (pane: SettingsPane) => backend.invoke<null>('permissions_open_settings', { pane }),
  });
}
