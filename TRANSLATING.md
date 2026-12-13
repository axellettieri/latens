# Translating Latens

Latens speaks 12 languages: the web interface, the program messages and the command line help.
The first translations were not written by native speakers, so corrections are very welcome.

## Where the texts are

One JSON file per language in [`crates/latens-node/i18n/`](crates/latens-node/i18n/):

| File | Language |
| --- | --- |
| `it.json` | Italiano (reference) |
| `en.json` | English (fallback) |
| `es.json` | Español |
| `fr.json` | Français |
| `de.json` | Deutsch |
| `pt.json` | Português |
| `nl.json` | Nederlands |
| `pl.json` | Polski |
| `ru.json` | Русский |
| `uk.json` | Українська |
| `ja.json` | 日本語 |
| `zh.json` | 简体中文 |

Each file maps a key to a text:

```json
"gui.search.results": "{0} results in {1} s",
```

Key prefixes tell you where a text appears:

- `gui.*` — the web interface
- `cli.*` — messages printed by the program (also shown in the interface status lines)
- `help.*` — `latens --help` and the help of each command

## Rules

1. **Change only the text on the right.** Never rename, add or remove keys.
2. **Keep every placeholder** `{0}`, `{1}`, … exactly once. You may move it inside the sentence
   if your grammar needs a different order (`{1} 秒で {0} 件の結果` is fine).
3. **Keep markup and special characters:** `\n` (new line), `<b>…</b>`, `↓ ↑`, `✕`, and leading
   spaces or separators such as `" · "` or `", "` at the start of a text — those texts are appended
   to others.
4. **Do not translate** command names and options (`--folder`, `--public-url`), code formats
   (`latens:<hash>#<key>` — you may translate the word inside `<…>`), product names (Latens,
   Veilid, BLAKE3, UPnP, CGNAT) and units (Mbit/s, MiB).
5. Prefer the terms your operating system uses in its own language (for example "folder",
   "settings", "File Explorer").

If something is unclear, compare with `it.json` (the original) or `en.json`.

## Checking your change

A check refuses any file with a missing or extra key, or with placeholders different from the
Italian original. It needs only Python:

```sh
python3 scripts/check-i18n.py
```

The same check runs automatically on every pull request that touches the translations, and
`cargo test -p latens-node --lib i18n` runs it as part of the Rust tests.

To see the result:

- interface: Settings → Language
- command line: `latens --language de --help` (or `LATENS_LANG=de`)

## Adding a language

1. Copy `en.json` to `<code>.json`, using the two-letter ISO 639-1 code (`sv`, `tr`, …).
2. Translate every text.
3. Add one line to `LANGUAGES` in [`crates/latens-node/src/i18n.rs`](crates/latens-node/src/i18n.rs):
   `("sv", "Svenska", include_str!("../i18n/sv.json")),` — the name as written in the language itself.
4. Add the code to `help.arg.language` in **every** file, so `--help` lists it.
5. Run the check above.

Right-to-left languages (Arabic, Hebrew, Persian) also need layout changes in the interface:
open an issue first.

## Pull requests

One pull request per language is easiest to review. Mention in the description whether you are a
native speaker. Contributions are licensed as the rest of the project (MIT OR Apache-2.0).
