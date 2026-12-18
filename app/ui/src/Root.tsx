import { MantineProvider, localStorageColorSchemeManager } from '@mantine/core';
import { QueryClientProvider } from '@tanstack/react-query';
import { useState } from 'react';
import { BackendProvider, type Backend } from './api';
import { App } from './App';
import { I18nProvider, type CatalogSource } from './i18n';
import { createQueryClient } from './state/queryClient';
import { theme } from './theme';

const colorSchemeManager = localStorageColorSchemeManager({ key: 'lagtrail.color-scheme' });

/** Providers around the app; tests pass the bundled catalog and a fake backend. */
export function Root({ source, backend }: { source: CatalogSource; backend: Backend }) {
  const [queryClient] = useState(createQueryClient);
  return (
    <MantineProvider
      theme={theme}
      defaultColorScheme="auto"
      colorSchemeManager={colorSchemeManager}
    >
      <BackendProvider backend={backend}>
        <QueryClientProvider client={queryClient}>
          <I18nProvider source={source}>
            <App />
          </I18nProvider>
        </QueryClientProvider>
      </BackendProvider>
    </MantineProvider>
  );
}
