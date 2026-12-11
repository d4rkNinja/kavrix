#!/usr/bin/env python3
"""Validate Kavrix single-package modular-monolith boundaries.

The checker uses only the Python standard library. It intentionally validates
source-level architectural references instead of merely trusting documentation.
It is conservative: when in doubt, it reports a violation rather than silently
accepting a boundary bypass.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    print("error: Python 3.11+ is required for tomllib", file=sys.stderr)
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"

MODULES = {
    "core",
    "shared",
    "security",
    "modules",
    "config",
    "infrastructure",
    "presentation",
    "commands",
    "cli",
    "bootstrap",
}

# Allowed references from one top-level module to another. `bootstrap` is the
# composition root and is intentionally the broadest non-interface layer.
ALLOWED: dict[str, frozenset[str]] = {
    "core": frozenset(),
    "shared": frozenset({"core"}),
    "security": frozenset({"core", "shared"}),
    "modules": frozenset({"core", "shared", "security"}),
    "config": frozenset({"core", "shared", "security"}),
    # Feature adapters may consume inward business contracts, but business
    # modules may never depend back on this concrete infrastructure layer.
    "infrastructure": frozenset({"core", "shared", "security", "config", "modules"}),
    "presentation": frozenset({"core", "shared", "security", "modules"}),
    "commands": frozenset({"core", "shared", "security", "modules", "presentation"}),
    "cli": frozenset({"core", "shared", "security", "modules", "presentation", "commands"}),
    "bootstrap": frozenset({
        "core",
        "shared",
        "security",
        "modules",
        "config",
        "infrastructure",
        "presentation",
    }),
}

REFERENCE_RE = re.compile(r"\b(?:use\s+)?crate::([A-Za-z_][A-Za-z0-9_]*)::")
USE_RE = re.compile(r"^\s*use\s+crate::([A-Za-z_][A-Za-z0-9_]*)\b", re.MULTILINE)


def owner_for(path: Path) -> str | None:
    relative = path.relative_to(SRC)
    if len(relative.parts) == 1:
        return None
    first = relative.parts[0]
    return first if first in MODULES else None


def line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def validate_manifest(errors: list[str]) -> None:
    manifest = ROOT / "Cargo.toml"
    if not manifest.is_file():
        errors.append("Cargo.toml is missing")
        return
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        errors.append(f"Cargo.toml is unreadable or invalid TOML: {error}")
        return

    if "workspace" in data:
        errors.append("Cargo.toml must not define an internal workspace")
    package = data.get("package")
    if not isinstance(package, dict) or package.get("name") != "kavrix":
        errors.append("Cargo.toml must define exactly one package named 'kavrix'")
    bins = data.get("bin", [])
    # ADR 0010 approves exactly two effective executable targets over the same
    # engine. `kavrix` is Cargo's automatic package binary at src/main.rs; it is
    # intentionally not repeated in [[bin]] because Tauri treats an explicit
    # package-named bin as a desktop artifact candidate even when default-run
    # selects the windowed executable. The only explicit target is the narrow
    # GUI-subsystem launcher at src/desktop-main.rs. No other executables are
    # permitted.
    if package.get("default-run") != "kavrix-desktop":
        errors.append("Cargo.toml must set default-run to 'kavrix-desktop' for Tauri binary selection")
    if not (ROOT / "src/main.rs").is_file():
        errors.append("the automatic console executable source src/main.rs is missing")
    allowed_explicit_bins = {"kavrix-desktop": "src/desktop-main.rs"}
    if not isinstance(bins, list) or len(bins) != len(allowed_explicit_bins):
        errors.append("Cargo.toml must define exactly the approved explicit [[bin]] target")
    else:
        for binary in bins:
            name = binary.get("name")
            if name not in allowed_explicit_bins or binary.get("path") != allowed_explicit_bins[name]:
                errors.append(f"unapproved executable target: {name!r} at {binary.get('path')!r}")

    if (ROOT / "crates").exists():
        errors.append("crates/ must not exist in the single-package modular monolith")

    for manifest in sorted(ROOT.rglob("Cargo.toml")):
        if manifest != ROOT / "Cargo.toml" and ".cargo" not in manifest.parts:
            errors.append(f"nested internal Cargo manifest is prohibited: {manifest.relative_to(ROOT)}")
    if (ROOT / "src/bin").exists():
        errors.append("src/bin/ is prohibited because it can create additional executables")

    dependencies = data.get("dependencies", {})
    if isinstance(dependencies, dict):
        for name, requirement in dependencies.items():
            version = None
            if isinstance(requirement, str):
                version = requirement
            elif isinstance(requirement, dict):
                version = requirement.get("version")
            if not isinstance(version, str) or not version.startswith("="):
                errors.append(f"dependency {name!r} must use an exact '=x.y.z' version requirement")


def validate_source(errors: list[str]) -> None:
    if not SRC.is_dir():
        errors.append("src/ is missing")
        return
    for module in sorted(MODULES):
        if module == "bootstrap":
            if not ((SRC / "bootstrap.rs").is_file() or (SRC / module).exists()):
                errors.append("src/bootstrap.rs is missing")
        elif not (SRC / module).exists():
            errors.append(f"src/{module}/ is missing")

    for path in sorted(SRC.rglob("*.rs")):
        owner = owner_for(path)
        if owner is None:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"{path}: source is not valid UTF-8")
            continue

        references: dict[str, int] = {}
        for pattern in (REFERENCE_RE, USE_RE):
            for match in pattern.finditer(text):
                target = match.group(1)
                if target in MODULES and target != owner:
                    references.setdefault(target, line_number(text, match.start()))

        for target, line in sorted(references.items()):
            if target not in ALLOWED[owner]:
                rel = path.relative_to(ROOT)
                errors.append(
                    f"{rel}:{line}: {owner} must not reference {target}; "
                    f"allowed inward references: {sorted(ALLOWED[owner]) or ['none']}"
                )


def main() -> int:
    errors: list[str] = []
    validate_manifest(errors)
    validate_source(errors)
    if errors:
        print("module boundary check failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print("module boundary check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
