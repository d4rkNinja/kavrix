#!/usr/bin/env python3
"""Validate the Kavrix documentation/engineering operating system.

This is a consistency gate, not proof that documented features are implemented.
It checks required files, structural completeness, stable identifier references,
harness adapters, stale-status contradictions, and local Markdown links.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []


def error(message: str) -> None:
    errors.append(message)


def read(relative: str) -> str:
    path = ROOT / relative
    if not path.exists():
        error(f"missing required file: {relative}")
        return ""
    return path.read_text(encoding="utf-8")


def require_files() -> None:
    expected: list[str] = [
        "AGENTS.md",
        "CONTRIBUTING.md",
        "docs/README.md",
    ]
    expected += [
        f"rules/{index:02d}-{name}.md"
        for index, name in enumerate(
            [
                "source-of-truth",
                "product-rules",
                "architecture-rules",
                "rust-rules",
                "security-rules",
                "command-rules",
                "service-reuse-rules",
                "desktop-rules",
                "tui-rules",
                "testing-rules",
                "documentation-rules",
                "release-rules",
            ]
        )
    ]
    expected += [
        f"docs/product/{name}.md"
        for name in [
            "vision",
            "principles",
            "terminology",
            "feature-catalog",
            "user-personas",
            "user-journeys",
            "product-scope",
            "roadmap",
        ]
    ]
    feature_names = [
        "credential-management",
        "vault-management",
        "storage-management",
        "cryptography",
        "key-management",
        "recovery-management",
        "policy-management",
        "access-management",
        "execution-management",
        "agent-management",
        "session-management",
        "activity-management",
        "data-management",
        "developer-tools",
        "system-management",
        "interface-parity",
    ]
    expected += [f"docs/features/{name}.md" for name in feature_names]
    expected += [
        f"docs/architecture/{name}.md"
        for name in [
            "overview",
            "repository-structure",
            "module-boundaries",
            "dependency-graph",
            "application-services",
            "credential-model",
            "storage-model",
            "command-lifecycle",
            "desktop-ipc",
            "tui-architecture",
            "concurrency",
            "error-handling",
        ]
    ]
    expected += [
        f"docs/contracts/{name}.md"
        for name in [
            "cli-commands",
            "application-operations",
            "desktop-commands",
            "request-response-types",
            "validation",
            "error-codes",
            "event-contracts",
        ]
    ]
    expected += [
        f"docs/security/{name}.md"
        for name in [
            "threat-model",
            "trust-boundaries",
            "security-invariants",
            "cryptographic-formats",
            "authorization-model",
            "secret-lifecycle",
            "platform-security",
            "desktop-security",
            "agent-security",
        ]
    ]
    expected += [
        f"docs/migration/{name}.md"
        for name in [
            "legacy-inventory",
            "feature-parity",
            "command-compatibility",
            "data-compatibility",
            "credential-model-migration",
            "implementation-phases",
        ]
    ]
    expected += [
        f"docs/engineering/{name}.md"
        for name in [
            "development-workflow",
            "testing-strategy",
            "agent-workflow",
            "dependency-policy",
            "release-process",
            "feature-traceability",
            "validation-evidence",
        ]
    ]
    skill_names = [
        "repository-audit",
        "feature-planning",
        "rust-development",
        "service-reuse",
        "cli-development",
        "tui-development",
        "tauri-integration",
        "react-development",
        "security-review",
        "compatibility-review",
        "testing",
        "documentation",
        "release-validation",
    ]
    expected += [f"skills/{name}/SKILL.md" for name in skill_names]
    expected += [f".devin/skills/{name}/SKILL.md" for name in skill_names]
    role_names = [
        "orchestrator",
        "product-agent",
        "architecture-agent",
        "rust-agent",
        "security-agent",
        "infrastructure-agent",
        "cli-agent",
        "tui-agent",
        "desktop-agent",
        "qa-agent",
        "documentation-agent",
        "review-agent",
    ]
    expected += [f"agents/roles/{name}.md" for name in role_names]
    expected += [f".devin/agents/{name}.md" for name in role_names]
    expected += [
        "agents/pipelines/feature-development.md",
        "agents/pipelines/incident-or-blocker.md",
        "agents/handoffs/task-handoff.md",
        "agents/checklists/orchestrator-completion.md",
        "agents/checklists/independent-review.md",
        "docs/adr/0006-tauri-single-package-integration.md",
        "docs/adr/README.md",
    ]
    for relative in expected:
        if not (ROOT / relative).exists():
            error(f"missing required file: {relative}")


def check_feature_specs() -> None:
    required = [
        "Purpose",
        "Existing implementation status",
        "Proposed improvements",
        "User journeys",
        "Business rules",
        "Domain entities",
        "Request and response contracts",
        "Validation",
        "CLI",
        "TUI",
        "Desktop",
        "Service dependencies",
        "Edge cases",
        "Compatibility considerations",
        "Acceptance criteria",
        "Test scenarios",
    ]
    for path in sorted((ROOT / "docs/features").glob("*.md")):
        text = path.read_text(encoding="utf-8")
        for needle in required:
            if needle.lower() not in text.lower():
                error(f"{path.relative_to(ROOT)} missing feature-spec content: {needle}")
        for marker in ["- **CLI**", "- **TUI**", "- **Desktop**"]:
            if marker not in text:
                error(f"{path.relative_to(ROOT)} missing interface bullet {marker}")
        lines = text.splitlines()
        headings = [(index, line) for index, line in enumerate(lines) if line.startswith("## ")]
        for position, (start, heading) in enumerate(headings):
            end = headings[position + 1][0] if position + 1 < len(headings) else len(lines)
            body = "\n".join(lines[start + 1 : end]).strip()
            if len(body) < 20:
                error(f"{path.relative_to(ROOT)} has empty/near-empty section {heading}")


def check_feature_catalog() -> None:
    text = read("docs/product/feature-catalog.md")
    rows = [line for line in text.splitlines() if line.startswith("| `KAV-")]
    ids: list[str] = []
    allowed = {"Existing", "Planned", "In progress", "Implemented", "Verified", "Deprecated", "Blocked"}
    for line in rows:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 7:
            error(f"feature catalog row has {len(cells)} cells instead of 7: {line[:100]}")
            continue
        feature_id = cells[0].strip("`")
        ids.append(feature_id)
        status = cells[5]
        if status not in allowed:
            error(f"feature {feature_id} uses non-registry status {status!r}")
    if len(ids) != len(set(ids)):
        error("feature catalog contains duplicate feature IDs")
    families: dict[str, list[int]] = defaultdict(list)
    for feature_id in ids:
        match = re.fullmatch(r"KAV-([A-Z]+)-(\d{3})", feature_id)
        if not match:
            error(f"malformed feature ID {feature_id}")
            continue
        families[match.group(1)].append(int(match.group(2)))
    for family, numbers in sorted(families.items()):
        expected = list(range(1, len(numbers) + 1))
        if sorted(numbers) != expected:
            error(f"feature family {family} IDs are not contiguous: {sorted(numbers)}")


def check_operations() -> None:
    operations = read("docs/contracts/application-operations.md")
    catalog = read("docs/product/feature-catalog.md")
    valid_features = set(re.findall(r"`(KAV-[A-Z]+-\d{3})`", catalog))
    operation_rows = [line for line in operations.splitlines() if line.startswith("| `OP-")]
    operation_ids: list[str] = []
    operation_names: list[str] = []
    for line in operation_rows:
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 7:
            error(f"operation row has {len(cells)} cells instead of 7: {line[:100]}")
            continue
        operation_ids.append(cells[0].strip("`"))
        operation_names.append(cells[2].strip("`"))
        for reference in re.findall(r"KAV-[A-Z]+-\d{3}", cells[3]):
            if reference not in valid_features:
                error(f"operation {cells[0]} references unknown feature {reference}")
    if len(operation_ids) != len(set(operation_ids)):
        error("duplicate operation IDs")
    if len(operation_names) != len(set(operation_names)):
        error("duplicate operation names")
    families: dict[str, list[int]] = defaultdict(list)
    for operation_id in operation_ids:
        match = re.fullmatch(r"OP-([A-Z]+)-(\d{3})", operation_id)
        if not match:
            error(f"malformed operation ID {operation_id}")
            continue
        families[match.group(1)].append(int(match.group(2)))
    for family, numbers in sorted(families.items()):
        if sorted(numbers) != list(range(1, len(numbers) + 1)):
            error(f"operation family {family} IDs are not contiguous: {sorted(numbers)}")

    desktop = read("docs/contracts/desktop-commands.md")
    valid_operations = set(operation_ids)
    for reference in re.findall(r"`(OP-[A-Z]+-\d{3})`", desktop):
        if reference not in valid_operations:
            error(f"desktop contract references unknown operation {reference}")


def check_skills_and_agents() -> None:
    required_sections = [
        "## Purpose",
        "## Activation conditions",
        "## Required inputs",
        "## Required documentation",
        "## Step-by-step workflow",
        "## Architectural rules",
        "## Validation commands",
        "## Required outputs",
        "## Failure handling",
        "## Completion criteria",
    ]
    for path in sorted((ROOT / "skills").glob("*/SKILL.md")):
        text = path.read_text(encoding="utf-8")
        for section in required_sections:
            if section not in text:
                error(f"{path.relative_to(ROOT)} missing section {section}")
        if not re.search(r"^1\. ", text, re.MULTILINE):
            error(f"{path.relative_to(ROOT)} does not contain a numbered step workflow")
        adapter = ROOT / ".devin/skills" / path.parent.name / "SKILL.md"
        if not adapter.exists():
            error(f"missing Devin skill adapter for {path.parent.name}")
        elif f"skills/{path.parent.name}/SKILL.md" not in adapter.read_text(encoding="utf-8"):
            error(f"Devin skill adapter for {path.parent.name} does not reference canonical skill")
    for path in sorted((ROOT / "agents/roles").glob("*.md")):
        adapter = ROOT / ".devin/agents" / path.name
        if not adapter.exists():
            error(f"missing Devin agent adapter for {path.name}")
        elif f"agents/roles/{path.name}" not in adapter.read_text(encoding="utf-8"):
            error(f"Devin agent adapter for {path.name} does not reference canonical role")


def check_links() -> None:
    documents = [
        *list((ROOT / "docs").rglob("*.md")),
        *list((ROOT / "rules").glob("*.md")),
        *list((ROOT / "agents").rglob("*.md")),
        *list((ROOT / "skills").rglob("*.md")),
        *list((ROOT / ".devin").rglob("*.md")),
        ROOT / "AGENTS.md",
        ROOT / "README.md",
        ROOT / "CONTRIBUTING.md",
        ROOT / "SECURITY.md",
    ]
    for path in documents:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            target = match.group(1).split("#", 1)[0]
            if not target or "://" in target or target.startswith("mailto:"):
                continue
            resolved = (path.parent / target).resolve()
            try:
                resolved.relative_to(ROOT)
            except ValueError:
                error(f"{path.relative_to(ROOT)} links outside repository: {target}")
                continue
            if not resolved.exists():
                error(f"{path.relative_to(ROOT)} has broken Markdown link {target}")


def check_stale_contradictions() -> None:
    stale = [
        "workspace currently has no Rust implementation",
        "crate manifests and no Rust source implementation",
        "There is no executable, vault format",
        "workspace has no implementation",
        "Manifest-only/unverified by missing boundary script",
    ]
    for path in (ROOT / "docs").rglob("*.md"):
        text = path.read_text(encoding="utf-8")
        for phrase in stale:
            if phrase in text:
                error(f"stale implementation-status contradiction in {path.relative_to(ROOT)}: {phrase}")
    adr = read("docs/adr/README.md")
    for needle in [
        "React/TypeScript tooling exception",
        "Async runtime policy",
        "Interface-parity matrix granularity",
    ]:
        if needle not in adr:
            error(f"ADR decision register missing unresolved decision: {needle}")


def main() -> int:
    require_files()
    check_feature_specs()
    check_feature_catalog()
    check_operations()
    check_skills_and_agents()
    check_links()
    check_stale_contradictions()
    if errors:
        print("documentation consistency check failed:", file=sys.stderr)
        for item in errors:
            print(f"- {item}", file=sys.stderr)
        return 1
    print("documentation consistency check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
