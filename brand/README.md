# Marshall X brand

One set for the site (`landing/`), the console (`marshall_x/console/static/`) and Security Lab.

**Name:** Marshall X in text, `marshall-x` in code.
**Slogan:** Prove every agent decision / Докажи каждое решение агента.

## Logo
`mark.svg` is the mark in colour; `mark-white.svg` and `mark-black.svg` are for one-colour print.
On screens it is small: 24 to 26 px, in the top left corner, next to the name. Keep a quarter of
its width clear around it. Do not stretch, recolour or outline it. Below 16 px use the name alone.

## Colour (`tokens.css`)
| Token | Value | Use |
|---|---|---|
| `--bg` | `#07090d` | page |
| `--card` | `#10161f` | panels |
| `--line` | `#212c3a` | borders |
| `--ink` | `#f4f7fa` | text, main button |
| `--dim` | `#9fadbc` | secondary text |
| `--blue` | `#5aa2f0` | waiting for a person, focus |
| `--ok` | `#3fd07a` | allowed, verified |
| `--amber` | `#f5b54a` | denied, emergency stop |

Amber, not red, means denied: a refusal is the product working, not a failure.
A verdict is always a word with its shape (tick, cross, clock), never colour alone.

## Type
Inter, or the system sans-serif when it is not installed. Monospace only for hashes, keys and ids.
Sentence case everywhere.

## Terms
| Code | English | Русский |
|---|---|---|
| `ALLOW` | Allowed | Разрешено |
| `DENY` | Denied | Отказано |
| `ESCALATE` | Waiting for a person (state), sent to a person (event) | Ждёт человека, передано человеку |
| `REQUIRE_MORE_EVIDENCE` | Needs more evidence | Не хватает улик |
| evidence | Evidence | Улики |
| policy, rule | Policy, rule | Политика, правило |
| Governor | Governor | Governor |
| vault | Journal | Журнал |
| kill switch | Emergency stop | Аварийная остановка |
| dry run | Trial mode | Пробный режим |

## Tone
Plain and exact. Say what works today and what is in development. Do not write "unbreakable",
"the only one", "guaranteed" or numbers nobody measured. Mark invented data as a sample.
