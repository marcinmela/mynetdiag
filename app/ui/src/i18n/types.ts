// Shapes returned by the Rust command `i18n_catalog` (crates/lagtrail-i18n).

export type Direction = 'ltr' | 'rtl';

export interface Resource {
  file: string;
  /** `builtin`: shipped in locales/; `pack`: from the app data translations/ folder. */
  origin: 'builtin' | 'pack';
  source: string;
}

export interface Language {
  code: string;
  /** Own name of the language; null for a translation pack without language.toml. */
  name: string | null;
  dir: Direction;
  /** Fully supported language (languages.toml `required = true`). */
  required: boolean;
  /** Set for pseudo-languages: the language they are generated from. */
  pseudoOf: string | null;
  /** In load order; later resources override earlier ones. */
  resources: Resource[];
}

export type PackIssueKind =
  'invalid-folder-name' | 'invalid-manifest' | 'unreadable-file' | 'no-ftl-files';

export interface PackIssue {
  path: string;
  kind: PackIssueKind;
  /** Technical detail (parser or I/O error), not translated. */
  detail: string | null;
}

export interface Catalog {
  defaultLanguage: string;
  languages: Language[];
  /** System locales, most preferred first. */
  systemLocales: string[];
  /** Language chosen from the system locales (or the default language). */
  systemLanguage: string;
  /** Folder for translation packs; null where packs are not supported. */
  translationsDir: string | null;
  packIssues: PackIssue[];
}

export interface CatalogSource {
  kind: 'tauri' | 'bundled';
  load(): Promise<Catalog>;
}
