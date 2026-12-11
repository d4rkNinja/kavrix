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
| Focus | `ring-ring`, `focus-visible:ring-2` | border+ring stacked frames; removing focus outlines |
| Structure | `border-border` | shadows as the only separation |
| Hover | `bg-hover` | `bg-muted` on elevated surfaces where it disappears |

The base palette has two appearances: **Paper** (light) and **Carbon** (dark),
selected by `data-theme` plus the `dark` class. Accent is orthogonal to meaning:
`data-accent` changes selected navigation, focus, and primary actions, while
security statuses keep their own `--status-*` tokens in both appearances.
Chart tokens are reserved for real data. `--hover` is a surface-relative
overlay rather than another solid surface: it remains visible on cards,
popovers, sidebar rows, and menu items in both Paper and Carbon. Interactive
rows and controls must expose this hover affordance together with focus-visible
styling; pointer cursor alone is not sufficient.

One appearance configuration drives the document through `data-*` attributes;
no screen owns its own theme logic:

| Attribute | Values | Effect |
| --- | --- | --- |
| `data-theme` | `light`, `dark` | Resolved appearance (System follows the OS) |
| `data-preset` | `dot-matrix`, `minimal`, `terminal` | Display emphasis, radius, dot geometry |
| `data-accent` | `mono`, `signal-red`, `phosphor-green`, `amber`, `electric-blue` | Selection, focus, primary action |
| `data-interface-font` | `geist-sans`, `inter`, `ibm-plex-sans` | Interface family |
| `data-display-font` | `doto`, `pixelify-sans`, `standard` | Display family |
| `data-technical-font` | `jetbrains-mono`, `geist-mono`, `ibm-plex-mono` | Technical family |
| `data-font-size` | `small`, `default`, `large` | Root type scale |
| `data-density` | `compact`, `comfortable`, `spacious` | Row, navigation, form, and control dimensions |
| `data-motion` | `full`, `reduced`, `off` | Feedback motion; OS reduced-motion always wins |

Dot-matrix geometry and density are tokens too (`--matrix-*`, `--density-*`),
so presets and density change shared components instead of forking them.
Appearance preferences persist in vault-independent local storage and never
require unlocking a vault.

TUI tokens come from `src/presentation/tui/theme`: `accent`, `text`, `dim`,
`danger`, plus `ascii` and `color` accessibility flags. Screens must use these
fields, never literal `Color::` values, so every theme and the no-color mode
stay consistent.

## Shape and elevation

- Radius scale derives from `--radius` (0.375rem): sm ~4px, md ~5px, lg 6px,
  xl ~8px, 2xl ~11px. Components consume the semantic aliases —
  `--radius-control`, `--radius-surface`, `--radius-overlay` — not raw
  steps. The Terminal preset squares the scale to 0.125rem; Minimal raises
  it to 0.5rem.
- Elevation is expressed with borders and one subtle shadow on overlays,
  sized only by `--shadow-popover` / `--shadow-overlay`. No stacked
  shadows, glow, or gradient chrome.
- User-chosen tag colors render through the shared `tag-badge-surface`
  utility (12% tint fill, 45% hairline border, full-strength tag text), so
  the tag palette never becomes a saturated solid pill.
- The mode switcher is a density-driven segmented tablist: icon + label
  segments, roughly 36px tall at the comfortable density, equal focus
  treatment, and real tablist semantics. It is the only top-level
  Credentials/Projects control.

## Application shell (integrated sidebar, floating workspace)

The unlocked workspace is one shared shell; no page defines its own outer
wrapper, gutter, or header chrome. The window is one continuous outer
background (`bg-background`) under the custom titlebar; the sidebar is
integrated flush into that background (no card, border, radius, or outer
padding) and only the main workspace floats as a single surface.
`SidebarProvider` + `Sidebar variant="flush"` own the sidebar geometry;
the workspace panel in `App.tsx` owns the float:

| Token | Value | Owner |
| --- | --- | --- |
| `--shell-gap` | 12px | Gap between the integrated sidebar and the floating workspace; also the workspace's top/bottom inset |
| `--shell-gutter` | 12px | Right-edge inset of the floating workspace |
| `--shell-workspace-radius` | 12px | Floating workspace corner radius |
| `--shadow-workspace` | subtle 8-24px blur | Floating workspace elevation (the one shell shadow) |
| `--shell-nav-height` | 36px | Navigation row height (all densities) |
| `--density-control` | 36px (comfortable) | Standard control height; the single density truth that shell and controls share |
| `--shell-titlebar-height` | 36px | Custom window title bar height |
| `--sidebar-width` | 16rem default, drag-resizable 13-26rem | Expanded integrated sidebar width (inline style from persisted drag state) |
| `--sidebar-width-icon` | 64px | Collapsed rail width |

- Expanded width: the sidebar track is exactly `--sidebar-width` (16rem
  default); the workspace floats 12px from it and keeps 12px from the
  right, top, and bottom window edges. Collapsed rail: 64px. The
  workspace separates by surface (`bg-card` on `bg-background`, `--sidebar`
  equals `--background` so the sidebar field is continuous) plus a
  restrained shadow and hairline ring — never a muddy gray panel.
- Internal composition, top to bottom: product identity (Kavrix mark +
  wordmark + collapse control), workspace controls (vault selector, then
  mode tabs — both flat rows, no bordered boxes), scrolling navigation
  (mode-specific groups + Management), footer (Management actions, then
  Lock vault). Only the central explorer region scrolls; the footer stays
  anchored. The sidebar owns the wordmark; the titlebar carries the mark
  alone (locked/onboarding states have no sidebar), so identity never
  renders twice.
- Collapsed: labels hide (`sr-only`), tooltips carry the names, vault and
  mode controls render centered icon-only, and a shield glyph plus the
  trigger's title/aria-label ("unlocked") mark the vault button — state is
  never carried by color alone. Every destination stays reachable.
- Exactly one route is selected at a time: when a Management destination
  (Storage, Security, Appearance, Settings) is open, the workspace-mode
  navigation carries no selected state (`routeSuppressed`), and vice
  versa. Folder/tag rows keep their filter highlight only; filter state
  is not route state.
- The selected navigation row carries a 2x2 Dot Matrix mark in the accent
  plus a `bg-sidebar-accent` fill — the shell's single signature detail.
  The mark is decorative (`aria-hidden`); the row already announces
  `aria-current="page"`.
- The collapse preference persists in vault-independent localStorage under
  `kavrix.sidebar.v1` and the drag width under `kavrix.sidebar-width.v1`,
  both read before first paint (no cookie — unreadable in the Tauri
  origin). Toggling keeps `Ctrl/Cmd+B`.
- Below 768px the docked sidebar hands off to the mobile sheet
  (`useIsMobile` and the `min-[48rem]` display gates move together); the
  Tauri minimum window is 760x600, so 760-767px windows run in sheet mode
  with a full-width workspace.
- The workspace header is a breadcrumb location label plus the command
  palette button; each page owns its single `h1` inside `PageHeader`.
  Onboarding, unlock, and error layouts stay separate but share tokens.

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


## Analytics truthfulness

Dashboard charts answer different questions. Do not render the same record as
several decorations:

- A trend appears only when the selected measure has activity in at least two
  returned buckets. One isolated record belongs in the recent-activity table,
  not in a falsely precise chart.
- Distribution and comparison charts require at least two non-zero categories.
  A single category is stated as a fact or omitted from the chart area rather
  than stretched into a 100% bar.
- Execution outcomes, scope, duration, and forecast panels appear only when
  their comparison or service gate is meaningful. Sparse periods use an honest
  limited-data state and retain exact records in the appropriate table.
- Projection is visually and verbally separate from measurement. Thresholds
  are monitoring preferences and never authorization state.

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


## 2026-12-07 implementation correction: lightweight transition atmosphere

The workspace transition atmosphere is no longer WebGL/canvas. It is a bounded
SVG dot field plus one hairline scanline, mounted only during a
Credentials/Projects switch and absent under reduced/off motion. This keeps the
dot-matrix identity while satisfying the performance rule that simple matrix
surfaces prefer CSS/SVG over GPU work. The global command palette uses the
shared `CommandDialog`/`cmdk` primitives; the dialog owns the command context
so palette content cannot render outside a functioning command tree.
