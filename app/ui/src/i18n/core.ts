import { FluentBundle, FluentResource } from '@fluent/bundle';
import { pseudolocalize } from './pseudo';
import type { Catalog, Language, Resource } from './types';

/**
 * Picks the first requested locale that matches an available language: exact match,
 * then the same language without a region (`pl-PL` → `pl`), then any region (`pt` → `pt-BR`).
 * Mirrors `negotiate` in crates/lagtrail-i18n.
 */
export function negotiate(
  requested: readonly string[],
  available: readonly string[],
  fallback: string,
): string {
  const parse = (code: string) => {
    const [language = '', ...rest] = code.split('.')[0]!.replace(/_/g, '-').split('-');
    return { full: [language, ...rest].join('-').toLowerCase(), language: language.toLowerCase() };
  };
  const candidates = available.map((code) => ({ code, ...parse(code) }));
  for (const wanted of requested.map(parse)) {
    if (!wanted.language) continue;
    const match =
      candidates.find((c) => c.full === wanted.full) ??
      candidates.find((c) => c.language === wanted.language && c.full === c.language) ??
      candidates.find((c) => c.language === wanted.language);
    if (match) return match.code;
  }
  return fallback;
}

export function findLanguage(catalog: Catalog, code: string): Language | undefined {
  return catalog.languages.find((language) => language.code === code);
}

/** Languages a message is looked up in: `de-AT` → `de-AT`, `de`, `en`. */
export function fallbackChain(catalog: Catalog, code: string): string[] {
  const chain: string[] = [];
  const push = (c: string) => {
    if (findLanguage(catalog, c) && !chain.includes(c)) chain.push(c);
  };
  const base = findLanguage(catalog, code)?.pseudoOf ?? code;
  push(base);
  if (base.includes('-')) push(base.split('-')[0]!);
  push(catalog.defaultLanguage);
  return chain;
}

/** Message and term ids defined by the resources. */
export function messageIds(resources: readonly Resource[]): Set<string> {
  const ids = new Set<string>();
  for (const resource of resources) {
    for (const entry of new FluentResource(resource.source).body) ids.add(entry.id);
  }
  return ids;
}

export interface Completion {
  /** Share of default-language messages that the language translates (0–1). */
  ratio: number;
  /** Number of messages shown in the fallback language. */
  missing: number;
}

export function completion(catalog: Catalog, code: string): Completion {
  const language = findLanguage(catalog, code);
  const reference = findLanguage(catalog, catalog.defaultLanguage);
  if (!language || !reference || language.pseudoOf || code === catalog.defaultLanguage) {
    return { ratio: 1, missing: 0 };
  }
  const expected = messageIds(reference.resources);
  const present = messageIds(language.resources);
  let translated = 0;
  for (const id of expected) if (present.has(id)) translated += 1;
  return {
    ratio: expected.size === 0 ? 1 : translated / expected.size,
    missing: expected.size - translated,
  };
}

/** Own name of the language, from languages.toml or language.toml, else from Intl. */
export function languageName(language: Language): string {
  if (language.name) return language.name;
  try {
    return (
      new Intl.DisplayNames([language.code], { type: 'language' }).of(language.code) ??
      language.code
    );
  } catch {
    return language.code;
  }
}

/** Languages offered in Settings; pseudo-languages only when `withPseudo`. */
export function selectableLanguages(catalog: Catalog, withPseudo: boolean): Language[] {
  return catalog.languages.filter((language) => withPseudo || !language.pseudoOf);
}

/** One bundle per language of the fallback chain, most specific first. */
export function createBundles(catalog: Catalog, code: string): FluentBundle[] {
  const pseudo = Boolean(findLanguage(catalog, code)?.pseudoOf);
  return fallbackChain(catalog, code).map((chainCode) => {
    const language = findLanguage(catalog, chainCode)!;
    const bundle = new FluentBundle(pseudo ? code : chainCode, {
      // Bidi isolation marks only matter in right-to-left texts.
      useIsolating: language.dir === 'rtl',
      transform: pseudo ? pseudolocalize : undefined,
    });
    for (const resource of language.resources) {
      const errors = bundle.addResource(new FluentResource(resource.source), {
        allowOverrides: true,
      });
      for (const error of errors) {
        console.warn(`[i18n] ${chainCode}/${resource.file}: ${error.message}`);
      }
    }
    return bundle;
  });
}
