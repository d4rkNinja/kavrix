# UI review checklist

Use for every screen, dialog, menu, and TUI view touched by a change.

## Content

- [ ] No fabricated counts, statuses, timestamps, or security claims
      (AS-006, AS-020).
- [ ] One term per concept; labels match engine vocabulary (AS-014).
- [ ] No marketing copy, emoji decoration, or badge spam (AS-001/003/005).

## Layout

- [ ] Spacing on the 4px scale; radius/type from tokens (AS-013).
- [ ] One surface per region; no nested cards or bento grids (AS-002).
- [ ] Works at 320px, 768px, 1024px, 1440px desktop; 80x24 and 120x30 TUI
      (AS-015).
- [ ] Long names/values wrap or truncate with a detail affordance; no overlap.
- [ ] Dark and light themes both pass; TUI ASCII and no-color modes both pass
      (AS-009/AS-016).

## Interaction

- [ ] Every control does something real or is disabled with a reason
      (AS-007).
- [ ] Hover, focus-visible, active, disabled, loading, empty, error states
      exist (AS-012/AS-019).
- [ ] Destructive actions confirm with the exact name and cancel-first focus;
      refusal explains why (AS-010).
- [ ] Dirty editors block close/switch with save/discard/cancel.
- [ ] Keyboard path complete; Escape closes one layer; focus returns.

## Security

- [ ] Secrets masked by default; reveal cleared on navigation/switch/resize.
- [ ] No secret in titles, toasts, logs, hints, argv, or persisted state.
- [ ] Staged plaintext buffers are dropped on workspace switch.
- [ ] No authorization decision derived from UI state or environment name.

## TUI specifics

- [ ] One border level, one status line, one hint line (AS-011).
- [ ] Unicode-width-aware layout; CJK and combining input do not break panes.
- [ ] Resize clears overlays; no stale frames; clean terminal on exit.
- [ ] Key hints list only available keys; `?` help matches reality.

## Evidence

- [ ] Frontend typecheck/lint/test/build pass.
- [ ] Rust fmt/clippy/test pass for TUI changes.
- [ ] `python3 -B scripts/check-ui-anti-slop.py` passes.
- [ ] New behavior covered by a test or explicitly recorded as a limitation.
- [ ] `docs/engineering/ui-audit-inventory.md` updated for touched screens.
