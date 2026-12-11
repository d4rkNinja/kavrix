# Typography

## Desktop

Three independent typography layers, chosen in Settings → Appearance. Every
face is bundled locally through Fontsource; Kavrix never fetches a font from a
CDN.

| Layer | Default | Alternatives | Used for |
| --- | --- | --- | --- |
| Display | Doto | Pixelify Sans; Standard (resolves to the interface font) | Brand, dashboard metric values, vault unlock, selected section headings, loading and empty-state marks, security visualizations |
| Interface | Geist Sans | Inter; IBM Plex Sans | Navigation, buttons, forms, dialogs, settings, credential names, tables, descriptions |
| Technical | JetBrains Mono | Geist Mono; IBM Plex Mono | Environment variable names, paths, commands, credential identifiers, audit logs, process ids, timestamps, execution output |

Visual presets adjust emphasis, never layout: **Dot Matrix** keeps the chosen
display face; **Minimal** resolves display type to the interface face and
calms dot geometry; **Terminal** resolves display type to the technical face
and squares the radius scale.

| Role | Size / line | Weight | Layer |
| --- | --- | --- | --- |
| Page title | 24 / 1.3 | 600 | Interface |
| Setup step title | 28-32 / 1.2 | 600 | Interface |
| Section title | 18 / 1.45 | 600 | Interface |
| Panel title | 15 / 1.45 | 600 | Interface |
| Body | 14 / 1.5 | 400 | Interface |
| Control / label | 13 / 1.5 | 500 | Interface |
| Secondary | 12-13 / 1.4 | 400 | Interface |
| Metric value | 24 / 1 | 500 | Display |
| Code / value | 13 / 1.5 | 400 | Technical |

Token mapping: `--text-page-title` (24px/32px - kept at 24px so the page
title stays clearly above the section role; see the page hierarchy in
`design-system.md`), `--text-section-title` (17px/25px),
`--text-panel-title` (15px/22px), `--text-control` (13px/20px - labels,
toggles, field titles, and dense chips; buttons and inputs render at body
size, `text-sm` 14px, so text never underfills a 36px control),
`--text-metric` (24px/1). Mobile text inputs keep `text-base` (16px) as the
iOS zoom guard; that is the one deliberate exception to the input role.

Rules:

- Dot-matrix type is for short values and identity; never for prose or a
  security decision the user must read carefully.
- One page title per screen; hierarchy comes from size and weight, not color.
- Uppercase micro-labels are allowed only for table headers and metadata
  keys, with letter-spacing and 12px.
- Numbers that users compare use tabular figures.
- Timestamps, identifiers, paths, and command output use the technical layer.
- Never truncate a security-relevant name without a tooltip or detail view.
- Font size is a centralized root scale (Small 87.5%, Default 100%, Large
  112.5%); components never override individual sizes to fake that setting.
- Licensing: every family is SIL OFL; the license text ships in its
  Fontsource package and is preserved by the build.
- No marketing headlines, no oversized hero type inside the app shell.

## TUI

Terminal text is the interface; hierarchy comes from position and the theme:

| Role | Style |
| --- | --- |
| Screen title | `accent` + bold, single line |
| Section heading | `text` + bold |
| Body | `text` |
| Secondary / hints | `dim` |
| Error | `danger` + `!` marker |
| Selection | `accent` marker `>` plus reverse/bold |
| Muted metadata | `dim`, single line, colon-separated |

Rules:

- Assume one cell per character; use `unicode-width` for all layout math.
- Never rely on color alone: pair with `>`, `!`, `?`, `[x]`, or words.
- Keep lines under the pane width; wrap with indentation instead of clipping.
- No emoji, no box-drawing required for comprehension (ASCII mode must work).
- Every hint line names real keys; never advertise an unavailable action.
