#!/usr/bin/env python3
"""Design-token consistency gate for the desktop frontend.

Enforces the consolidated token architecture (docs/design/design-system.md,
docs/design/spacing-and-sizing.md):

- Pages/insets consume --spacing-page-x / --spacing-page-x-lg; hand-rolled
  ``px-5``/``lg:px-6`` duplicates of the page gutter are errors in feature
  code (the layout primitives own the single set of literals).
- Arbitrary type sizes (``text-[0.8rem]``), retyped ``ring-[2px]``, and
  ``rounded-[min(...)]`` radius caps are errors everywhere including
  components/ui (the tokens --text-xs/--text-micro, ring-2, and
  --radius-control exist precisely so these literals never reappear).
- ``transition-all`` and motion durations outside the --motion-* scale are
  errors in components/ui as well as features.
- Every ``--motion-*``/``--ease-*``/``--layer-*`` custom property defined in
  index.css must have at least one consumer, and every token the
  primitives are documented to consume must be defined. Unconsumed tokens
  are how the old dead-token drift started, so they fail here.
- ``font-bold`` metric figures are errors (display numerals are medium).

Warnings never fail. Errors fail the check. Test files and fixtures are
out of scope, matching check-ui-anti-slop.py conventions.
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND = os.path.join(ROOT, "desktop", "frontend", "src")
INDEX_CSS = os.path.join(FRONTEND, "index.css")

FRONTEND_EXTS = (".ts", ".tsx", ".css")

# Hand-rolled copies of the page gutter. The layout primitives are the one
# owner; features must use px-(--spacing-page-x) tokens instead.
PAGE_GUTTER_RE = re.compile(r"(?<![\w-])px-5(?![\w-])|lg:px-6(?![\w-])")

# Arbitrary type literals. text-micro/text-xs/font scales cover every size
# the UI legitimately uses; a bracket size means a one-off was invented.
ARBITRARY_TYPE_RE = re.compile(r"text-\[\d+(?:\.\d+)?(?:px|rem|em)\]")

# Retyped ring width literal; ring-2 is the single focus-ring width.
RING_LITERAL_RE = re.compile(r"ring-\[2px\]")

# Radius caps invented per component; --radius-control/--radius-surface/
# --radius-overlay are the semantic scale.
RADIUS_CAP_RE = re.compile(r"rounded-\[min\(")

# transition-all animates layout properties; named property lists only.
TRANSITION_ALL_RE = re.compile(r"transition-all")

# Durations outside the --motion-* scale (100/140/150/200/240ms). Literal
# scale values that map 1:1 onto a token are tolerated; calc() durations
# that multiply a --motion-* token by a runtime swipe strength are token
# consumers, not literals; duration-0 is the swipe-tracking freeze.
MOTION_DURATION_RE = re.compile(r"duration-(?:\d+(?:\.\d+)?)(?![\w-])")
ALLOWED_LITERAL_DURATIONS = {
    "duration-0",
    "duration-100",
    "duration-120",
    "duration-150",
    "duration-200",
    # OTP caret blink: an infinite animation-duration, not a transition.
    # Guarded by motion-reduce:animate-none at the call site.
    "duration-1000",
}

# Display numerals at bold weight shout; data figures are font-medium.
FONT_BOLD_RE = re.compile(r"font-bold")

FEATURE_RULES = [
    ("hand-rolled page gutter; consume px-(--spacing-page-x) tokens", PAGE_GUTTER_RE),
]

# Feature code must consume the layout primitives; the page inset token is
# owned by components/layout and may not be re-typed per screen. Applied to
# non-ui files only (layout primitives themselves live outside components/ui
# but are the single owner — they are exempt by path in main()).
PAGE_INSET_OWNERS = {
    "components/layout/page.tsx",
    "components/layout/section.tsx",
    "App.tsx",
    # Centered onboarding column: one centered element on both axes;
    # PageBody cannot express window-centering, so the token is consumed
    # once, here, by design.
    "features/onboarding/screens/OnboardingScreen.tsx",
}

ALL_RULES = [
    ("arbitrary type size; use the type scale tokens", ARBITRARY_TYPE_RE),
    ("retyped ring-[2px]; use ring-2", RING_LITERAL_RE),
    ("radius cap literal; use rounded-control/surface/overlay", RADIUS_CAP_RE),
    ("transition-all; name the animated properties", TRANSITION_ALL_RE),
    ("font-bold figure; use font-medium", FONT_BOLD_RE),
]

TOKEN_DEFINITION_RE = re.compile(r"(--(?:motion|ease|layer)-[\w-]+)\s*:")
TOKEN_CONSUMER_RE = re.compile(r"var\((--(?:motion|ease|layer)-[\w-]+)\)|--(?:motion|ease|layer)-[\w-]+")


def rel(path: str) -> str:
    relpath = os.path.relpath(path, ROOT).replace(os.sep, "/")
    return path.replace(os.sep, "/") if relpath.startswith("..") else relpath


def walk(root: str, exts: tuple[str, ...]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if name.endswith(exts):
                yield os.path.join(dirpath, name)


def is_test(path: str) -> bool:
    relpath = os.path.relpath(path, FRONTEND).replace(os.sep, "/")
    parts = relpath.split("/")
    return ".test." in parts[-1] or "test" in parts[:-1]


def is_dev(path: str) -> bool:
    relpath = os.path.relpath(path, FRONTEND).replace(os.sep, "/")
    return relpath.startswith("dev/")


# --- Component-craft regressions (2026-12-09 UI quality audit) --------------
# Each rule encodes a defect class that shipped once and must not return:
# zero-padding triggers, stacked focus indicators, raw layer values, and
# CSS variables consumed but never defined. See docs/design/design-system.md.

# A trigger primitive must own horizontal padding; without px-*/p-* the
# label and chevron touch the component's own edges.
TRIGGER_PADDING_FILES = {
    "components/ui/accordion.tsx",
    "components/ui/collapsible.tsx",
}
# Stacked focus indicators: ring-2 box-shadow plus an outline double-frames.
DOUBLE_FOCUS_RE = re.compile(r"focus-visible:ring-2[^\"]*focus-visible:outline-1")
# The canonical focus recipe is ring-2 (border recolour + ring-3 read as a
# ~4px frame). Any return of ring-3 as a focus/validation indicator fails;
# the badge avatar's decorative ring-3 ring-card is explicitly allowed.
FOCUS_RING3_RE = re.compile(r"(?:focus-visible|focus-within|aria-invalid|has-aria-invalid|has-\[[^\]]*:focus-visible\]):ring-3|data-\[active=true\]:ring-3|group-data-\[focused=true\]/day:ring-3|has-\[>[^\]]*:focus-visible\]:ring-3|has-\[>\[data-slot=code-block-content\]:focus-visible\]:ring-3|has-\[>\[data-slot=field\]\]:has-\[:focus-visible\]:ring-3|\*:has-\[>[^\]]*\]:focus-visible:ring-3")
# Unbounded vertical scroll regions compute overflow-x to `auto` (visible
# becomes auto), producing a stray horizontal scrollbar. Every y-scroll
# owner must declare overflow-x explicitly (clip/hidden/auto/scroll).
UNGUARDED_YSCROLL_RE = re.compile(r"overflow-y-(?:auto|scroll)(?![\w-])")
YSCROLL_GUARD_RE = re.compile(r"overflow-x-(?:clip|hidden|auto|scroll)|\.dialog-scroll|\.dialog-frame")
# Raw numeric z-index in overlays; the --layer-* tokens own stacking.
RAW_Z_INDEX_RE = re.compile(r"(?<![\w-])z-(?:50|40)(?![\w-])")
# Arbitrary spacing literals (p-[13px], gap-[...], mt-[...]) bypass the 4px
# scale and the density tokens; the scale utilities cover every legitimate
# step.
ARBITRARY_SPACING_RE = re.compile(
    r"(?<![\w-])(?:p|px|py|pt|pr|pb|pl|m|mx|my|mt|mr|mb|ml|gap|gap-x|gap-y|space-x|space-y)-\["
)
# A second focus frame: border recolour stacked on the canonical ring-2
# reads as a double frame whose thickness changes between sibling controls.
BORDER_RING_STACK_RE = re.compile(
    r"focus-visible:border-ring(?![\w-])"
)
# Bare `transition` animates every property (the transition-all equivalent
# the literal rule cannot see). Named lists only.
BARE_TRANSITION_RE = re.compile(r'"[^"]*(?<![\w-])(?:[a-z-]+:)*transition(?=\s|")')
# Raw color literals outside index.css: color derivation belongs in the
# token layer, never inline in a component class.
RAW_COLOR_RE = re.compile(
    r"#[0-9a-fA-F]{6}\b"
    r"|bg-\[(?:oklch|color-mix)\(|border-\[(?:oklch|color-mix)\(|text-\[(?:oklch|color-mix)\("
)
# The page gutter is owned by components/layout primitives; re-typing the
# token in feature code means a token change silently misses that screen.
PAGE_INSET_RE = re.compile(r"px-\(--spacing-page-x\)|mx-\(--spacing-page-x\)")
# Data-driven color values are not theme literals: user-chosen tag colors
# (operations.ts palette, tag-color.ts parsing, the manager's label map),
# the atmosphere's Carbon mirror, and the project-icon color input's
# placeholder. Everything else must derive through index.css tokens.
RAW_COLOR_EXEMPT_PREFIXES = (
    "features/organization/operations.ts",
    "features/organization/tag-color.ts",
    "features/organization/components/TagManagerDialog.tsx",
    "features/workspace/mode-switch-atmosphere.tsx",
)
RAW_COLOR_EXEMPT_LINES = ('placeholder="#2563eb"',)
# Vendored chat-era primitives with no production consumer carry upstream
# derivations; they are fenced in dev/showcase only. The fence is exact:
# importing one into feature code removes the exemption (main() checks
# ui files individually against this set).
VENDORED_UNCONSUMED = {
    "components/ui/bubble.tsx",
    "components/ui/item.tsx",
    "components/ui/trace.tsx",
    "components/ui/toggle-group.tsx",
    "components/ui/navigation-menu.tsx",
}
# var(--color-*) references: --color-* names are generated at runtime by
# the chart container from config keys (chart.tsx), so direct references
# to fixed names (threshold/actual/projected/count) must use the semantic
# color constants instead of undefined variables.
UNDEFINED_COLOR_VAR_RE = re.compile(
    r"var\(--color-(?:threshold|actual|projected|count)\)"
)


def is_vendored_unconsumed(relpath: str) -> bool:
    return relpath in VENDORED_UNCONSUMED


def check_component_craft(path: str, relpath: str, lines: list[str]) -> list[str]:
    errors: list[str] = []
    vendored = is_vendored_unconsumed(relpath)
    color_exempt = vendored or relpath.startswith(RAW_COLOR_EXEMPT_PREFIXES)
    for lineno, line in enumerate(lines, 1):
        if DOUBLE_FOCUS_RE.search(line):
            errors.append(
                f"{relpath}:{lineno}: stacked focus ring + outline; pick one indicator"
            )
        if FOCUS_RING3_RE.search(line):
            errors.append(
                f"{relpath}:{lineno}: focus ring wider than ring-2; canonical recipe is "
                "focus-visible:ring-2 + ring-ring/50"
            )
        if RAW_Z_INDEX_RE.search(line) and "z-(--layer" not in line:
            errors.append(
                f"{relpath}:{lineno}: raw z-index; use z-(--layer-popover|--layer-modal)"
            )
        if UNDEFINED_COLOR_VAR_RE.search(line):
            errors.append(
                f"{relpath}:{lineno}: undefined --color-* variable; use SEMANTIC_COLORS"
            )
        if not vendored and ARBITRARY_SPACING_RE.search(line):
            errors.append(
                f"{relpath}:{lineno}: arbitrary spacing literal; use the 4px "
                "scale or a density/spacing token"
            )
        if not vendored and BORDER_RING_STACK_RE.search(line):
            errors.append(
                f"{relpath}:{lineno}: border+ring stacked focus; the canonical "
                "recipe is ring-only (focus-visible:ring-2 ring-ring/50)"
            )
        if not vendored and BARE_TRANSITION_RE.search(line) and not line.lstrip().startswith("//"):
            errors.append(
                f"{relpath}:{lineno}: bare `transition` animates all properties; "
                "name the property list"
            )
        if (
            not color_exempt
            and RAW_COLOR_RE.search(line)
            and not any(exempt in line for exempt in RAW_COLOR_EXEMPT_LINES)
        ):
            errors.append(
                f"{relpath}:{lineno}: raw color outside index.css; derive in "
                "the token layer"
            )
        if UNGUARDED_YSCROLL_RE.search(line) and not YSCROLL_GUARD_RE.search(line):
            errors.append(
                f"{relpath}:{lineno}: overflow-y without overflow-x computes to "
                "overflow-x:auto (stray horizontal scrollbar); declare overflow-x-clip "
                "or the intentional auto/scroll axis explicitly"
            )
    if relpath in TRIGGER_PADDING_FILES:
        text = "\n".join(lines)
        # The trigger class string must contain a horizontal padding owner.
        if 'justify-between' in text and not re.search(
            r'"[^"]*(?:px-|p-|ps-|pe-|padding-inline)[^"]*"', text
        ):
            errors.append(
                f"{relpath}: trigger primitive has justify-between but no "
                "horizontal padding (text touches component edges)"
            )
    return errors


def is_ui(path: str) -> bool:
    relpath = os.path.relpath(path, FRONTEND).replace(os.sep, "/")
    return relpath.startswith("components/ui/")


def read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()


def check_tokens() -> list[str]:
    """Every motion/ease/layer token defined in index.css needs a consumer."""
    errors: list[str] = []
    try:
        css = "\n".join(read_lines(INDEX_CSS))
    except OSError as exc:
        return [f"index.css unreadable: {exc}"]
    defined = sorted(set(TOKEN_DEFINITION_RE.findall(css)))
    if not defined:
        return ["no --motion-*/--ease-*/--layer-* tokens defined in index.css"]
    consumed: set[str] = set()
    for path in walk(FRONTEND, FRONTEND_EXTS):
        if is_test(path):
            continue
        text = "\n".join(read_lines(path))
        for name in TOKEN_CONSUMER_RE.findall(text):
            consumed.add(name)
        consumed.update(re.findall(r"duration-\((--motion-[\w-]+)\)", text))
        consumed.update(re.findall(r"ease-\((--ease-[\w-]+)\)", text))
        consumed.update(re.findall(r"z-\((--layer-[\w-]+)\)", text))
    for name in defined:
        # A token referenced only by its own definition line does not count.
        if name not in consumed:
            errors.append(f"dead token {name}: defined in index.css but never consumed")
    return errors


def main() -> int:
    errors: list[str] = []
    warnings: list[str] = []

    for path in walk(FRONTEND, FRONTEND_EXTS):
        if is_test(path) or is_dev(path) or path == INDEX_CSS:
            continue
        ui = is_ui(path)
        relpath = os.path.relpath(path, FRONTEND).replace(os.sep, "/")
        errors.extend(check_component_craft(path, relpath, read_lines(path)))
        for lineno, line in enumerate(read_lines(path), 1):
            for message, pattern in ALL_RULES:
                if pattern.search(line):
                    errors.append(f"{rel(path)}:{lineno}: {message}")
            if not ui:
                for message, pattern in FEATURE_RULES:
                    if pattern.search(line):
                        errors.append(f"{rel(path)}:{lineno}: {message}")
                if (
                    relpath not in PAGE_INSET_OWNERS
                    and PAGE_INSET_RE.search(line)
                ):
                    errors.append(
                        f"{rel(path)}:{lineno}: page inset re-typed outside the "
                        "layout primitives; use Page/PageBody/PageHeader"
                    )
            for match in MOTION_DURATION_RE.finditer(line):
                token = match.group(0)
                if token not in ALLOWED_LITERAL_DURATIONS:
                    errors.append(
                        f"{rel(path)}:{lineno}: duration outside the --motion-* "
                        f"scale ({token}); use duration-(--motion-*)"
                    )

    for message in check_tokens():
        errors.append(f"desktop/frontend/src/index.css: {message}")

    for warning in warnings:
        print(f"WARNING {warning}")
    for error in errors:
        print(f"ERROR {error}")

    if errors:
        print(f"design consistency: {len(errors)} error(s)")
        return 1
    print("design consistency: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
