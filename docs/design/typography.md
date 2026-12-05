# Typography

## Desktop

Font: Geist Variable (`@fontsource-variable/geist`), with the system sans
fallback. No display font, no script font, no second family.

| Role | Size / line | Weight | Usage |
| --- | --- | --- | --- |
| Page title | 20-24 / 1.3 | 600 | One per screen |
| Section title | 16 / 1.4 | 600 | Panels, dialog titles |
| Body | 14 / 1.5 | 400 | Default text and forms |
| Label | 13 / 1.4 | 500 | Field and control labels |
| Secondary | 12-13 / 1.4 | 400 | Descriptions, timestamps |
| Code / value | 13 / 1.5 | 400 mono | Variable names, argv, identifiers |

Rules:

- One page title per screen; hierarchy comes from size and weight, not color.
- Uppercase micro-labels are allowed only for table headers and metadata
  keys, with letter-spacing and 11-12px.
- Numbers that users compare use tabular figures.
- Never truncate a security-relevant name without a tooltip or detail view.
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
