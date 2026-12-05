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

## Enforcement

- `docs/engineering/ui-review-checklist.md` is the review procedure.
- `scripts/check-ui-anti-slop.py` mechanically rejects emoji, raw palette
  utilities, banned motion/decoration utilities, arbitrary pixel type sizes,
  and literal TUI colors outside the theme.
- Frontend lint/typecheck/tests and Rust clippy/tests remain mandatory gates.
- A violation is either fixed or recorded as a documented limitation with
  the owning feature ID; it is never silently waived.
