#!/usr/bin/env python3
"""Low-false-positive checks for the UI anti-slop rules (AS-001..AS-020).

Supplements manual review against docs/engineering/ui-anti-slop-rules.md. It
only flags mechanical, high-confidence violations in first-party UI source;
user content, test fixtures, generated shadcn components, and the centralized
TUI theme are out of scope. Warnings never fail the check.
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND = os.path.join(ROOT, "desktop", "frontend", "src")
TUI = os.path.join(ROOT, "src", "presentation", "tui")

FRONTEND_EXTS = (".ts", ".tsx", ".js", ".jsx", ".css")

# Pictographs, emoticons, transport, flags, misc symbols, dingbats, and the
# emoji presentation selector. Arrows, bullets, dashes, and box drawing are
# deliberately absent so typographic punctuation stays legal.
EMOJI_RE = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]")
PALETTE_RE = re.compile(
    r"\b(?:bg|text|border|ring|from|to|via)-(?:red|green|blue|yellow|orange|amber|"
    r"emerald|rose|sky|violet|purple|pink|indigo|teal|cyan|lime|slate|gray|zinc|"
    r"neutral|stone)-[0-9]{2,3}\b"
)
BANNED_UTILITY_RE = re.compile(r"transition-all|backdrop-blur|bg-gradient")
ARBITRARY_TYPE_RE = re.compile(r"text-\[\d+px\]")
TODO_RE = re.compile(r"\bTODO\b|\bFIXME\b|[Cc]oming soon")


def rel(path: str) -> str:
    relpath = os.path.relpath(path, ROOT).replace(os.sep, "/")
    return path.replace(os.sep, "/") if relpath.startswith("..") else relpath


def walk(root: str, exts: tuple[str, ...]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if name.endswith(exts):
                yield os.path.join(dirpath, name)


def excluded_frontend(path: str) -> bool:
    relpath = os.path.relpath(path, FRONTEND).replace(os.sep, "/")
    parts = relpath.split("/")
    return (
        relpath.startswith("components/ui/")
        or ".test." in parts[-1]
        or "test" in parts[:-1]
    )


def read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()


def frontend_findings(path: str):
    for lineno, line in enumerate(read_lines(path), 1):
        if EMOJI_RE.search(line):
            yield lineno, "error", "decorative emoji (AS-001)"
        if PALETTE_RE.search(line):
            yield lineno, "error", "raw Tailwind palette color; use a token (AS-004)"
        if BANNED_UTILITY_RE.search(line):
            yield lineno, "error", "banned utility: transition-all/backdrop-blur/bg-gradient (AS-004, AS-017)"
        if ARBITRARY_TYPE_RE.search(line):
            yield lineno, "error", "arbitrary type size; use the type scale (AS-013)"


def rust_code_lines(lines: list[str]):
    """Yield (lineno, code) outside #[cfg(test)] modules, without // comments."""
    skip_depth = None
    depth = 0
    pending_test = False
    for lineno, line in enumerate(lines, 1):
        code = line.split("//", 1)[0]
        opens, closes = code.count("{"), code.count("}")
        if skip_depth is not None:
            depth += opens - closes
            if depth <= skip_depth:
                skip_depth = None
            continue
        if pending_test:
            if "{" in code:
                skip_depth = depth
                depth += opens - closes
                pending_test = False
                if depth <= skip_depth:
                    skip_depth = None
                continue
            if ";" in code:
                pending_test = False
        if "#[cfg(test)]" in code:
            pending_test = True
            depth += opens - closes
            continue
        depth += opens - closes
        yield lineno, code


def tui_findings(path: str):
    if os.path.relpath(path, TUI).replace(os.sep, "/") == "theme/mod.rs":
        return
    for lineno, code in rust_code_lines(read_lines(path)):
        if "Color::" in code:
            yield lineno, "error", "literal Color::; use theme vocabulary (AS-009)"


def todo_warnings(path: str):
    for lineno, line in enumerate(read_lines(path), 1):
        if TODO_RE.search(line):
            yield lineno, "warning", "unfinished marker or placeholder copy (AS-007)"


def main() -> int:
    for root in (FRONTEND, TUI):
        if not os.path.isdir(root):
            print(f"error: scanned root not found: {rel(root)}", file=sys.stderr)
            return 1

    errors = 0
    findings = []
    for path in walk(FRONTEND, FRONTEND_EXTS):
        if excluded_frontend(path):
            continue
        findings.extend((path, *f) for f in frontend_findings(path))
        findings.extend((path, *f) for f in todo_warnings(path))
    for path in walk(TUI, (".rs",)):
        findings.extend((path, *f) for f in tui_findings(path))
        findings.extend((path, *f) for f in todo_warnings(path))

    for path, lineno, level, message in findings:
        if level == "error":
            errors += 1
        print(f"{rel(path)}:{lineno}: {level}: {message}")

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
