# Task handoff — Dot Matrix appearance redesign pass

## State

The worktree already contained a broad Dot Matrix/appearance implementation. This pass corrected integration gaps rather than replacing it: global command palette, motion-preference wiring, lightweight SVG transition atmosphere, segmented primary activity charts, accessible settings tabs, mobile sidebar trigger, semantic overlay tokens, and bundled font license distribution.

## Verification

Passed: frontend typecheck, 300 frontend tests, lint with warnings only, frontend build, cargo fmt/check/clippy, module boundaries, and UI anti-slop. Browser preview interaction verified the command palette and Paper dashboard rendering.

Not green/incomplete: `scripts/check-docs.py` fails on pre-existing `.factory/skills/context-doctor` format/link defects unrelated to this redesign. `cargo test --locked` is not green on Windows: library tests passed 417/417 with one ignored MongoDB test, but 12 CLI black-box tests fail because protected configuration-directory enforcement is unavailable/unsafe on this platform. No production Tauri/webview, packaging, MongoDB, or cross-platform visual evidence exists.

## Important constraints

Do not treat `preview.html` mock IPC as production evidence. Do not add policy/grant/audit/backup screens unless the Rust IPC and product workflows exist; current desktop coverage is Credentials, Projects, Usage, Security, Settings/Storage, notes, and templates. Appearance remains vault-independent localStorage (`kavrix.appearance.v1`).

---

# Addendum — Floating shell + global token/density consolidation (2026-12-09)

## State

Two passes landed on top of the redesign above. (1) Floating sidebar shell
(`Sidebar variant="floating"`, 256px panel / 64px rail, 12px outer gaps) with
the Unslop cleanup. (2) A six-auditor token/density consolidation: one
spacing owner per boundary (`--spacing-page-x` 12px / `-lg` 16px, shell
gutter 8px), density wired to all default-size controls (32px comfortable),
`DialogContent` size prop, motion/layer token primitives, radius aliases,
stepped sidebar surfaces, uncapped detail panes, unified 24px page titles,
and a new `scripts/check-design-consistency.py` gate. Full detail:
`docs/engineering/ui-audit-inventory.md` § Token consolidation + density pass.

## Verification (this pass)

- Frontend: typecheck 0 errors, oxlint 0 errors, 314/314 vitest, vite build ok; tokens verified present in built CSS.
- Rust: `cargo fmt --check`, `check`, `clippy -D warnings`, `test` (437 passed, 1 ignored) all pass — note the earlier handoff's Windows CLI black-box failures did not reproduce in this run.
- Gates: design-consistency, anti-slop, docs, module-boundaries all exit 0.
- Measured spacing (CDP audit, 1920–800, both modes/states): sidebar→title 24px @≥1024 (was 40), 20px @800 (was 36); zero horizontal overflow. Screenshots in `target/kavrix-test-tmp/ui-shots/review/after/`.
- Independent final review (fresh worker): SHIP-WITH-FIXES on runtime checks; the one major (VariableTable select-all indeterminate unwired) is fixed and runtime-verified (`aria-checked="mixed"`, dash renders). Review captures in `target/kavrix-test-tmp/ui-shots/final-review/`.

## Known remaining items (deliberately unchanged)

Duplicate Kavrix wordmark (titlebar + sidebar); saturated `network 1` tag
pill; dashboard symmetric card grid; Projects empty-state voids;
`advanced-data-table` rebuild (focus rings added, layout system untouched);
27 unused `components/ui` modules left in place (vendored set, harmless).
Tauri native window was not launched — all visual evidence is the dev
preview with mock IPC, same limitation as the pass above.
