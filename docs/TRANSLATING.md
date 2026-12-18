# Translating Lagtrail

Lagtrail uses the [Fluent](https://projectfluent.org/) format (`.ftl`). English is the default and
fallback language: any text missing from a translation appears in English. This means a partial
translation works right away. Technical details: [ADR 001](adr/001-translations.md).

## Where the texts are

```text
locales/
├─ languages.toml      # list of languages shipped with the app
├─ en/                 # English: the reference for all languages
│  ├─ shell.ftl        # sidebar and shared texts
│  ├─ overview.ftl     # one tab = one file
│  ├─ …
│  └─ cli.ftl          # command-line version
└─ pl/                 # Polish: the same files and keys
```

Every message has an identifier and a text. The English original in `locales/en/settings.ftl`:

```ftl
# $count – number of texts missing in the selected language
settings-language-missing =
    { $count ->
        [one] { $count } text is not translated yet and is shown in English.
       *[other] { $count } texts are not translated yet and are shown in English.
    }
```

A translation keeps the identifier and the variable but uses the plural forms of its own language.
Polish (`locales/pl/settings.ftl`), for example, needs three forms instead of English's two, so the
same message has this shape there (the translated sentences are written in the target language):

```ftl
settings-language-missing =
    { $count ->
        [one] …singular form…
        [few] …form for 2–4, 22–24, …
       *[many] …form for 0, 5–21, 25–31, …
    }
```

Rules:

- **Do not change identifiers** (the part before `=`) or variable names (`{ $count }`).
- You may use fewer variables than the original, but you may not add new ones.
- Choose the plural forms (`[one]`, `[few]`, `[many]`, `[other]`) that your language needs; one of
  them must be marked with an asterisk (`*`) as the default. Categories for each language:
  [CLDR plural rules](https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html).
- `{ -app-name }` is the app name. Do not translate it.

## A new language in the repository

1. Create the files (example for German):

   ```bash
   cargo xtask i18n new de
   ```

   This creates `locales/de/` with a copy of the English files. All messages are commented out
   (`# `), so at first the whole interface is in English.

2. Add the language to `locales/languages.toml`:

   ```toml
   [[language]]
   code = "de"
   name = "Deutsch"   # the language's name in that language
   # dir = "rtl"      # only for right-to-left languages
   ```

3. Translate: remove `# ` from all lines of a message and replace the English text. Messages left
   commented out stay in English.

4. Check the translation:

   ```bash
   cargo xtask i18n check
   ```

   The command prints the completion level (e.g. `de: 12/45 messages translated (26%)`) and errors:
   syntax errors, keys that do not exist in English, and variables that the original does not pass.

5. Build the app (`npm run tauri dev`). The language appears in **Settings → Language** together
   with its completion level. No code changes are needed.

A language gets `required = true` only once it is fully translated and maintained (currently
English and Polish). From then on, `i18n check` in CI reports an error for every missing key.

## A language pack without rebuilding

You can also try a translation in the installed app, without compiling:

1. Open **Settings → Translation packs** and copy the folder path. By default:
   - macOS: `~/Library/Application Support/org.lagtrail.desktop/translations/`
   - Windows: `%APPDATA%\org.lagtrail.desktop\translations\`
   - Linux: `~/.local/share/org.lagtrail.desktop/translations/`
2. Put a folder named after the language code there, e.g. `de/`, with `.ftl` files (it may contain
   only some of the files and only some of the messages).
3. Optionally add `de/language.toml`:

   ```toml
   name = "Deutsch"
   dir = "ltr"
   ```

   Without this file the app finds the language name on its own (for `de`: "Deutsch").

4. Click **Reload translations** and select the language.

A pack for a language that the app already has (e.g. `pl/`) overrides only the messages it
contains. This is a way to fix individual texts.

A pack can be checked with the same tool:

```bash
cargo xtask i18n check --pack "/path/to/translations/de"
```

## Pseudo-locale en-XA

In a development build (`npm run tauri dev`) the language list includes **English (pseudo)**. It
replaces English letters with similar accented characters and makes texts about one third longer.
Plain English text in this mode means text hard-coded in the source (a bug), and truncated text
marks a place where a longer translation will not fit.
