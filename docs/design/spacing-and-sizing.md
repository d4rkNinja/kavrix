# Spacing and sizing

## Scale

All spacing uses the 4px base scale (Tailwind units): 4, 8, 12, 16, 24, 32,
48, 64. Nothing uses arbitrary pixel values except fixed control heights and
the mode switcher segments.

| Context | Value |
| --- | --- |
| Inline icon gap | 8px |
| Field internal padding | 8-12px |
| Form field vertical gap | 12px |
| Related control group | 8px |
| Section padding | 12px (`--spacing-panel`) |
| Screen gutter | 16px via `--spacing-page-x` / `--spacing-page-x-lg` (single owner: layout primitives) |
| Dialog padding | 16px |
| Table row height | 40px comfortable / 36px compact via `--density-row` |

Every layout boundary has exactly one spacing owner. The effective
sidebar-to-content distance is the 12px shell gap plus the 16px page inset
(28px total) — pages never add their own margins on top.

## Density tokens

Interface density changes control dimensions and rhythm, never layout
structure. Every value is consumed from shared tokens in `index.css`:

| Token | Compact | Comfortable | Spacious | Consumed by |
| --- | --- | --- | --- | --- |
| `--density-pad` | 8px | 12px | 16px | Standard and advanced table cells |
| `--density-control` | 32px | 36px | 40px | Buttons, inputs, select/native-select triggers, toggles, input groups (default size) |
| `--density-form-gap` | 6px | 10px | 12px | Field and field-group spacing |
| `--density-row` | 36px | 40px | 48px | Table head/`density-cell` row height |

Sidebar navigation rows deliberately do not follow density
(`--shell-nav-height`, 36px at every density) so collapsed/expanded
geometry never shifts when density changes.

Density is a user preference in Settings → Appearance. It must not reorder
navigation, hide content, or change which actions exist.

## Controls

- Button/input/select height: density-driven default (36px comfortable),
  32px small, 40px large. `xs` (28px) and `sm` (32px) sizes are
  intentionally below the comfortable default - they mark secondary inline
  actions, not primary targets.
- Minimum pointer target: 40x40px, or 44x44 on touch layouts.
- Icon-only buttons always have `aria-label` and a tooltip.
- The mode switcher is a density-driven segmented tablist (36px at the
  comfortable default) with equal-height segments; it is a tablist, not a
  switch.

## Motion and layering

- Durations consume `--motion-instant` (100ms), `--motion-fast` (150ms),
  `--motion-exit` (140ms), `--motion-normal` (200ms), `--motion-layout`
  (240ms); easings consume `--ease-enter`, `--ease-exit`, `--ease-standard`,
  `--ease-in-out`. No component retypes a duration or curve.
- Overlay stacking consumes `--layer-popover` and `--layer-modal` (both 50;
  portal/DOM order decides above/below, as before). Add a layer token only
  together with its first consumer.

## Layout

- Desktop shell: integrated flush sidebar 256px expanded / 64px collapsed
  (drag-resizable 208-416px expanded), one floating workspace with a 12px
  gap to the sidebar and 12px outer insets (tokens in
  `docs/design/design-system.md` § Application shell), content fluid.
  Page-level breakpoints key off the floating workspace panel with
  Tailwind container queries (`@container` on the workspace root,
  `@min-[…]:`), never off the window width: sidebar collapse/drag changes
  available width at a fixed window size. The sidebar becomes an
  off-canvas sheet below the 768px mobile breakpoint; the Tauri window
  minimum is 760x600, so 760-767px windows run in sheet mode with a
  full-width workspace and no app-wide horizontal scroll at any size.
- Scrolling ownership: the shell and titlebar are stationary; only the
  sidebar explorer region and the workspace content scroll. Every scroll
  container declares its horizontal axis explicitly (`overflow-x-clip`
  alongside `overflow-y-auto`) so no stray horizontal scrollbar appears.
  Dense technical tables opt into internal horizontal scroll via the
  `Table wide` prop; all other tables fill their container and truncate.
- Breakpoints: container bands are declared per component in rem
  (`@min-[28rem]`, `@min-[36rem]`, `@min-[45rem]`, `@min-[52rem]`,
  `@min-[62rem]`, `@min-[75rem]`); viewport breakpoints `sm` 640, `md`
  768, `lg` 1024, `xl` 1280 remain only for surfaces outside the workspace
  container (onboarding, the mobile sheet).
- Tables scroll horizontally inside their container; the page never scrolls
  horizontally.
- Dialogs: max-width sm 420, md 520, lg 640; never full-bleed on desktop.
  Sheets slide from the right for details; dialogs for short decisions.
- Dialog bodies that can overflow use the shared `.dialog-body` utility
  (85vh cap + scroll) instead of per-file viewport magic values. Embedded
  scroll panels use a scale value such as `max-h-96`.

## TUI

- Minimum supported terminal: 80x24. Comfortable: 120x30.
- Reserve one row for the mode bar, one for status/errors, one for key hints.
- Panes are separated by a single column or row; no nested borders.
- Truncate with `...` only after width measurement; prefer wrapping.
