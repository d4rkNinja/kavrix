# Architecture decision records

ADRs are permanent architecture decisions. Accepted ADRs outrank feature specs and implementation.

## Index

- 0001–0004: historical/stub workspace-era decisions; consult ADR 0005 before use.
- 0005: single-package modular monolith — active and authoritative.
- 0006: Tauri single-package integration — proposed/blocked pending spike.

## Unresolved decision register

1. Exact Tauri layout/config-path/build mechanism.
2. Windows console behavior for one CLI/GUI executable.
3. React/TypeScript tooling exception scope under the current anti-TypeScript branch rule.
4. Stable-ID execution reference syntax versus legacy `field:` references.
5. Uniform `--session` availability versus exact legacy coverage.
6. Native update/packaging channel replacing npm self-update.
7. Treatment of legacy write-only `config.toml`.
8. Bare `grant <secret>` sugar versus canonical `grant create` (current evidence favors create-only).
9. Destroy stdin-frame order confirmation with fixtures (implementation order favored).
10. Exact per-command `--limit` bounds replication versus unification.
11. `--output-key-file` versus `--destination` precedence.
12. Canonical JSON collation corner cases.
13. Compatibility floor versus intentional product redesign for credential-centric simplified commands.
14. Async runtime policy if the official MongoDB driver requires Tokio.
15. Interface-parity matrix granularity: workflow-level versus operation-level evidence.
16. Whether any mobile entry point is ever in scope; currently no mobile product commitment exists.
