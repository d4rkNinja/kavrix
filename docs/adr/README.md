# Architecture decision records

ADRs are permanent architecture decisions. Accepted ADRs outrank feature specs and implementation.

## Index

- 0001–0004: historical/stub workspace-era decisions; consult ADR 0005 before use.
- 0005: single-package modular monolith — active and authoritative.
- 0006: Tauri single-package integration — proposed/blocked pending spike.
- 0007: React desktop frontend tooling scope — accepted for `desktop/frontend/` presentation assets only.

## Unresolved decision register

1. Exact Tauri layout/config-path/build mechanism.
2. Windows console behavior for one CLI/GUI executable.
3. Stable-ID execution reference syntax versus legacy `field:` references.
4. Uniform `--session` availability versus exact legacy coverage.
5. Native update/packaging channel replacing npm self-update.
6. Treatment of legacy write-only `config.toml`.
7. Bare `grant <secret>` sugar versus canonical `grant create` (current evidence favors create-only).
8. Destroy stdin-frame order confirmation with fixtures (implementation order favored).
9. Exact per-command `--limit` bounds replication versus unification.
10. `--output-key-file` versus `--destination` precedence.
11. Canonical JSON collation corner cases.
12. Compatibility floor versus intentional product redesign for credential-centric simplified commands.
13. Async runtime policy if the official MongoDB driver requires Tokio.
14. Interface-parity matrix granularity: workflow-level versus operation-level evidence.
15. Whether any mobile entry point is ever in scope; currently no mobile product commitment exists.
