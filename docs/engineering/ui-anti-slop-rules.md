# UI anti-slop rules

Normative rules for desktop and TUI. `AS-` identifiers are cited in reviews.
User-authored content (credential names, notes, project names, values) is
exempt from decoration rules; it is always sanitized for terminal control
characters.

- **AS-001 No decorative emoji.** Icons are Lucide on desktop and text/ASCII
  markers in the TUI. Emoji only if the user typed them.
- **AS-002 No card soup.** One surface per region. No grids of identical
  cards, no bento layouts, no nested cards, no card inside a dialog.
- **AS-003 No badge spam.** Badges only for real states (revision, status,
  count). Never for decoration or every word.
- **AS-004 No gradients or glow.** Flat tokens, borders, and one shadow on
  overlays. No gradient text, no neon, no glassmorphism.
- **AS-005 No marketing copy.** No hero headlines, testimonials, "supercharge",
  or exclamation marks inside the app.
- **AS-006 No fabricated data.** Counts, timestamps, security status, usage,
  and progress come from typed engine responses. Placeholders are labeled.
- **AS-007 No placeholder interactions.** Every button, menu item, and key
  does something real or is disabled with a visible reason. No dead links,
  no "coming soon" actions.
- **AS-008 No duplicate navigation.** One location per concept; Usage appears
  once; the mode switcher is the only Credentials/Projects control.
- **AS-009 No color-only communication.** Pair state color with text, icon,
  marker, or shape in both surfaces.
- **AS-010 No security regression for convenience.** No auto-reveal, no
  persisted plaintext, no secret in logs/argv/titles/toasts/URLs, no bypass
  of confirmation for destructive or authorized actions.
- **AS-011 No TUI clutter.** One border level, one status line, one hint line;
  no ASCII art, no duplicate panes, no key hints for unavailable actions.
- **AS-012 No lazy polishing.** Every screen, dialog, menu, and state is
  reviewed: hover, focus, disabled, loading, empty, error, long content,
  narrow width, dark/light, ASCII/no-color, Unicode width.
- **AS-013 No arbitrary values.** Spacing on the 4px scale; radius from the
  token scale; type from the type scale. No magic pixels.
- **AS-014 No inconsistent terms.** One term per concept ("environment",
  "variable", "credential reference", "execution") across UI, docs, and CLI.
- **AS-015 No fake responsiveness.** Layouts collapse intentionally at
  defined breakpoints; nothing overlaps or clips at 80 columns / 320px.
- **AS-016 No inaccessible controls.** Labels, focus rings, keyboard paths,
  contrast AA, target size, and reduced-motion support are mandatory.
- **AS-017 No animation theater.** Motion only for feedback (120-240 ms);
  respect reduced motion; never animate data tables or ambient loops.
- **AS-018 No redundant chrome.** No toolbar plus menu plus context menu
  triplicating the same action unless each has a distinct role.
- **AS-019 No inconsistent empty/error states.** Every list has an explicit
  empty and error state with a next action; every mutation reports the typed
  result.
- **AS-020 No unverified claims.** "Verified" only with evidence; UI copy
  never claims encryption, isolation, or platform support beyond the docs.
- **AS-021 No permanent execution panel.** Running a command is a focused
  sheet or dialog opened from the environment it targets. No always-visible
  run panel, command builder, or output log beside the variable table.
- **AS-022 No duplicate sidebars.** One global sidebar per window. A
  workspace never renders its own project or organization column beside it.
- **AS-023 No vault selector outside the shell.** Vault identity and
  switching live at the top of the global sidebar. Toolbars and screens never
  repeat a vault picker, and switching vault is a re-unlock, never a filter.
- **AS-024 No permanent selection checkboxes.** Bulk operations require an
  explicit selection mode with a visible exit and a summary bulk bar. Rows
  stay free of checkboxes otherwise.
- **AS-025 No generic type icons.** Credential rows use the icon of their
  real template type (database, terminal, key file, note, identity, braces),
  falling back to a key only when the type is genuinely unknown. Never a key
  for everything, never an emoji.
- **AS-026 No shell for typed commands.** Simplified command input is parsed
  deterministically into an executable plus argv. Reject pipes, redirection,
  chaining, substitution, expansion, and unterminated quoting with an
  explanation; never hand the string to a shell.
- **AS-027 No meaningless badges.** A badge must change what the user would
  do (a real state, a warning, an error). Revision numbers, counts, and "ok"
  markers belong in details or history, not on every row and header.
- **AS-028 No session reset for presentation.** Mode, view, filter, and
  selection changes never re-initialize storage, crypto, or the unlocked
  session. Only an explicit lock, vault switch, or profile change may do so.
- **AS-029 No fake charts or chart-shaped placeholders.** A chart asserts a
  measurement, so it may only render returned records; an invented shape is
  fabricated evidence. Prohibited: a sample sparkline, a donut with made-up
  slices, an axis with synthetic points, or a decorative SVG posing as data.
  Allowed: a labelled skeleton while loading, an explicit empty state with the
  reason, or a table when the data is not chart-shaped.
- **AS-030 No hardcoded statistics or fabricated activity.** Every count,
  timestamp, ranking row, and heatmap cell comes from the typed analytics
  response. Prohibited: literal numbers in a metric tile, lorem activity rows,
  a static heatmap, or a client-clock "updated" time. Allowed: "Not recorded"
  for a null timestamp, and documented fixtures in tests only.
- **AS-031 No arbitrary per-chart colors.** One semantic mapping decides
  color from series identity, never from chart order or taste. Prohibited: a
  new palette per chart, rainbow series, random hex values. Allowed: shared
  theme tokens for recorded, denied, projected, and muted plus the outcome and
  operation identity maps.
- **AS-032 No unnecessary pie/donut charts.** Prohibited: a donut for ten
  categories, a pie for a time series, or a donut that repeats a table.
  Allowed: a donut for a small part-to-whole set (at most five categories)
  where proportion is the actual question; bars, rows, or a table otherwise.
- **AS-033 No excessive metric cards.** Hierarchy beats card soup. Prohibited:
  a wall of identical cards, one card per number, or more than six summary
  metrics. Allowed: one summary definition list with at most six recorded
  counts, each with a unit hint, and the detail in charts and tables below.
- **AS-034 No fabricated growth percentages.** A delta or percentage appears
  only from the service's previous-window totals. Prohibited: "+12% vs last
  week" when the previous window has no records, a delta computed against
  zero, or an arrow with nothing to compare. Allowed: an explicit "No
  comparison data" state.
- **AS-035 No misleading security scores.** Prohibited: a synthesized
  "security score", a letter grade, a gauge mixing unrelated counts, or a
  threshold presented as a policy decision. Allowed: named findings with
  their evidence (expired, rotation due, missing required field, never
  referenced, removed environment) and monitoring thresholds labelled as
  preferences.
- **AS-036 No heavy animation dependencies.** Prohibited: WebGL, canvas
  animation loops, Lottie or video for a transition, or a new animation
  library for a workspace switch. Allowed: CSS keyframes and the existing
  motion helper, with the full desktop workspace transition inside
  300-500 ms (a minimal variant may be shorter), a terminal transition inside
  100-200 ms, and reduced motion honored.
- **AS-037 No fake terminal or "hacking" messages.** Prohibited: scrolling
  hex, "ACCESS GRANTED", fake log lines, or pseudo-technical chatter in a
  transition or dashboard. Allowed: a silent geometric transition or one
  factual status line.
- **AS-038 No blocking or stuck animation.** Prohibited: a transition that
  waits on data, disables the keyboard, or can remain on screen; an animation
  without a commit and a timeout. Allowed: a decorative overlay that commits
  the switch independently of loading, clears on a safety timeout, and has an
  instant path under reduced motion or "Off".
- **AS-039 No sensitive data in transition overlays or chart output.**
  Prohibited: credential names or values, environment values, captured
  output, or a DOM copy inside an overlay; secret values in tooltips, axes,
  labels, or tables. Allowed: counts, labels, timestamps, stable identities,
  and status words already shown elsewhere in the interface.
- **AS-040 No frontend-only authorization.** A hidden control is not a
  permission, a filter is not an access boundary, and a threshold grants
  nothing. Prohibited: treating client-side visibility as authorization.
  Allowed: read-only projections of what the engine authorized for the
  unlocked vault, with filters that only narrow or annotate.
- **AS-041 No duplicated analytics logic.** Prohibited: recomputing totals,
  windows, growth, forecast gating, or staleness in React or the TUI, or two
  chart components that aggregate differently. Allowed: one Rust analytics
  service, with presentation layers that only format, select, and render.

## Enforcement

- `docs/engineering/ui-review-checklist.md` is the review procedure.
- `scripts/check-ui-anti-slop.py` mechanically rejects emoji, raw palette
  utilities, banned motion/decoration utilities, arbitrary pixel type sizes,
  and literal TUI colors outside the theme (AS-001..AS-020).
- AS-021..AS-041 are structural rules verified in review against this
  document and `docs/engineering/ui-review-checklist.md`. Dashboard
  changes and the workspace mode-switch fade (`mode-switch.tsx`) are
  reviewed against AS-029..AS-041 in addition to the general rules.
- Frontend lint/typecheck/tests and Rust clippy/tests remain mandatory gates.
- A violation is either fixed or recorded as a documented limitation with
  the owning feature ID; it is never silently waived.
