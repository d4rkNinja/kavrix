# Kavrix design system

Kavrix has two presentation surfaces over one Rust engine: the Tauri/React
desktop and the Ratatui terminal. Both must feel like the same product:
quiet, dense, precise, and security-first. Neither surface may invent data,
security claims, or navigation that the engine cannot back.

## Principles

1. **One job per surface.** Desktop optimizes for rich editing and comparison;
   TUI optimizes for speed, keyboard flow, and low-bandwidth terminals.
2. **The engine is the truth.** Counts, statuses, revisions, and security
   states come from typed engine responses. Never render a plausible number.
3. **Quiet by default.** Neutral surfaces, one accent, no decorative color.
   Color communicates state only when paired with text or an icon.
4. **Density with air.** Tables and lists are compact; surrounding space
   establishes hierarchy instead of cards and borders.
5. **Reversible first.** Destructive actions confirm with the exact name,
   explain the consequence, and default to cancel.
6. **Motion is feedback.** 120-240 ms, ease-out, and disabled under
   `prefers-reduced-motion`. No ambient animation.

## Tokens

Desktop tokens live in `desktop/frontend/src/index.css` as CSS variables
consumed through Tailwind v4 `@theme inline`. Use semantic utilities only:

| Purpose | Token | Never |
| --- | --- | --- |
| Page | `bg-background text-foreground` | raw hex or `oklch(...)` |
| Panel | `bg-card text-card-foreground` | ad-hoc gray values |
| Secondary | `bg-muted text-muted-foreground` | opacity-only contrast |
| Action | `bg-primary text-primary-foreground` | colored buttons for decoration |
| Danger | `text-destructive` / `border-destructive` | red for non-destructive emphasis |
| Focus | `ring-ring`, `focus-visible:ring-3` | removing focus outlines |
| Structure | `border-border` | shadows as the only separation |

The palette is intentionally neutral (base-nova, neutral base color). A single
accent comes from `--primary`; chart tokens are reserved for real data.

TUI tokens come from `src/presentation/tui/theme`: `accent`, `text`, `dim`,
`danger`, plus `ascii` and `color` accessibility flags. Screens must use these
fields, never literal `Color::` values, so every theme and the no-color mode
stay consistent.

## Shape and elevation

- Radius scale derives from `--radius` (0.625rem): sm 6px, md 8px, lg 10px,
  xl 14px, 2xl 18px. Controls use md, surfaces lg, overlays xl.
- Elevation is expressed with borders and one subtle shadow on overlays.
  No stacked shadows, glow, or gradient chrome.
- The mode switcher is a compact segmented tablist: icon + label segments,
  roughly 32px tall, equal focus treatment, and real tablist semantics. It is
  the only top-level Credentials/Projects control.

## Iconography

- Desktop: Lucide only, 16px inline and 20px in prominent controls, stroke 2.
- TUI: text glyphs and ASCII (`[x]`, `>`, `!`, `?`, `-`) with an ASCII fallback;
  Nerd Font glyphs are optional decoration, never required to understand.
- Never use emoji as UI iconography. User-authored content is exempt.

## State vocabulary

Every interactive element defines: default, hover, active, focus-visible,
disabled, loading, error, and empty. Loading uses `Spinner` with a text label;
empty uses `Empty` with a next action; errors state what failed and what the
user can do. Skeletons only where content is genuinely pending.

## Motion

- 120 ms for hover/press, 180 ms for overlays, 240 ms for layout transitions.
- Animate opacity/transform only; never width/height of data tables.
- Respect `prefers-reduced-motion: reduce` by removing non-essential motion.

## Lint enforcement

The desktop workspace uses `@shadcn/lint` through Oxlint
(`desktop/frontend/.oxlintrc.json`). The rules `no-arbitrary-values`,
`no-raw-colors`, `no-inline-styles`, `no-unknown-classes`, and
`require-static-classes` are errors; `no-restyle` is a warning while the
existing component overrides are migrated. Screen and feature code must
resolve every error before a change is complete. The vendored primitives under
`src/components/ui/` are the design-system layer itself, so the structural
rules that would report their internals are disabled there.
