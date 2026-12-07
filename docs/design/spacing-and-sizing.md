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
| Section padding | 16-24px |
| Screen gutter | 16px mobile / 24-32px desktop |
| Dialog padding | 24px |
| Table row height | 40px comfortable / 32px dense |

## Density tokens

Interface density changes control dimensions and rhythm, never layout
structure. Every value is consumed from shared tokens in `index.css`:

| Token | Compact | Comfortable | Spacious | Consumed by |
| --- | --- | --- | --- | --- |
| `--density-nav` | 28px | 32px | 40px | Sidebar navigation rows |
| `--density-pad` | 8px | 12px | 16px | Standard and advanced table cells |
| `--density-control` | 28px | 32px | 36px | Inputs and default select triggers |
| `--density-form-gap` | 4px | 8px | 12px | Field and field-group spacing |
| `--density-row` | 32px | 40px | 48px | Minimum row height utility |
| `--density-gap` | 8px | 16px | 24px | Related control groups |

Density is a user preference in Settings → Appearance. It must not reorder
navigation, hide content, or change which actions exist.

## Controls

- Button/input/select height: 36px default, 32px small, 40px large.
- Minimum pointer target: 40x40px, or 44x44 on touch layouts.
- Icon-only buttons always have `aria-label` and a tooltip.
- The mode switcher is a compact 32px segmented tablist with equal-height
  segments; it is a tablist, not a switch.

## Layout

- Desktop shell: sidebar 240-280px, content max-width 1200-1440px, details
  pane 320-420px. Collapse panes below 1024px.
- Breakpoints: `sm` 640, `md` 768, `lg` 1024, `xl` 1280.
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
