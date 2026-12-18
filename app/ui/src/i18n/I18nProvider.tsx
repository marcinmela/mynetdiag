import { LocalizationProvider, ReactLocalization, useLocalization } from '@fluent/react';
import type { FluentVariable } from '@fluent/bundle';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { createBundles, findLanguage } from './core';
import type { Catalog, CatalogSource } from './types';

/** `system` follows the system language; otherwise a language code. */
export type LanguagePreference = 'system' | (string & {});

const STORAGE_KEY = 'lagtrail.language';

export interface I18nState {
  catalog: Catalog;
  source: CatalogSource['kind'];
  preference: LanguagePreference;
  /** Language in use after resolving `system` and unknown codes. */
  language: string;
  setPreference(preference: LanguagePreference): void;
  /** Reads the catalog again (picks up new or changed translation packs). */
  reload(): Promise<void>;
}

const I18nContext = createContext<I18nState | null>(null);

function readPreference(): LanguagePreference {
  try {
    return localStorage.getItem(STORAGE_KEY) ?? 'system';
  } catch {
    return 'system';
  }
}

function resolveLanguage(catalog: Catalog, preference: LanguagePreference): string {
  if (preference !== 'system' && findLanguage(catalog, preference)) return preference;
  return catalog.systemLanguage;
}

interface I18nProviderProps {
  source: CatalogSource;
  /** Shown until the catalog is loaded (no translations exist yet at that point). */
  fallback?: ReactNode;
  children: ReactNode;
}

export function I18nProvider({ source, fallback = null, children }: I18nProviderProps) {
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [preference, setPreferenceState] = useState<LanguagePreference>(readPreference);

  const reload = useCallback(async () => {
    try {
      setCatalog(await source.load());
    } catch (e) {
      setError(e);
    }
  }, [source]);

  useEffect(() => {
    let cancelled = false;
    source.load().then(
      (loaded) => {
        if (!cancelled) setCatalog(loaded);
      },
      (e: unknown) => {
        if (!cancelled) setError(e);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [source]);

  const setPreference = useCallback((next: LanguagePreference) => {
    setPreferenceState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Storage unavailable: the choice lasts until the app is closed.
    }
  }, []);

  const language = catalog ? resolveLanguage(catalog, preference) : null;

  const l10n = useMemo(
    () => (catalog && language ? new ReactLocalization(createBundles(catalog, language)) : null),
    [catalog, language],
  );

  useEffect(() => {
    if (!catalog || !language) return;
    document.documentElement.lang = language;
    document.documentElement.dir = findLanguage(catalog, language)?.dir ?? 'ltr';
  }, [catalog, language]);

  const state = useMemo<I18nState | null>(
    () =>
      catalog && language
        ? { catalog, source: source.kind, preference, language, setPreference, reload }
        : null,
    [catalog, source.kind, preference, language, setPreference, reload],
  );

  if (error) throw error instanceof Error ? error : new Error(String(error));
  if (!state || !l10n) return fallback;

  return (
    <I18nContext.Provider value={state}>
      <LocalizationProvider l10n={l10n}>{children}</LocalizationProvider>
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nState {
  const state = useContext(I18nContext);
  if (!state) throw new Error('useI18n() must be used inside <I18nProvider>');
  return state;
}

/** `t(id, args)` formats a message from the .ftl files. Use literal ids (see i18n check). */
export function useT(): (id: string, args?: Record<string, FluentVariable>) => string {
  const { l10n } = useLocalization();
  return useCallback((id, args) => l10n.getString(id, args ?? null, id), [l10n]);
}

/**
 * `ta(id, attribute, args)` formats an attribute of a message, such as `.body` or `.action`
 * (literal ids, as for `useT`).
 */
export function useTAttr(): (
  id: string,
  attribute: string,
  args?: Record<string, FluentVariable>,
) => string {
  const { l10n } = useLocalization();
  return useCallback(
    (id, attribute, args) => {
      const bundle = l10n.getBundle(id);
      const pattern = bundle?.getMessage(id)?.attributes[attribute];
      return bundle && pattern ? bundle.formatPattern(pattern, args ?? null) : `${id}.${attribute}`;
    },
    [l10n],
  );
}
