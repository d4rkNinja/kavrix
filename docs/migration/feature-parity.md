# Feature parity matrix

This matrix maps legacy capabilities to the revised product. Detailed feature requirements live in `docs/features/`; implementation status lives in `docs/product/feature-catalog.md`.

| Legacy capability | Target feature | Disposition |
| --- | --- | --- |
| Flat v2 credential commands | Simple credential compatibility | Preserve/read/migrate; simplified UX adapter |
| Context/service/item structured model | Credential + optional folder | Migrate; do not expose mandatory hierarchy |
| Typed fields/notes/history | Credential fields/notes/history | Preserve |
| Multi-vault database containers | Vault management | Preserve |
| File/MongoDB profiles | Storage profiles | Preserve advanced functionality |
| Policy/grant/audit firewall | Policy/grant/activity | Preserve and simplify UX |
| Agent broker | Agent management | Preserve core differentiator |
| Recovery/key/session files | Key/recovery/session management | Preserve formats and semantics |
| Ink TUI | Ratatui TUI | Rewrite; preserve evaluated behavior where practical |
| npm self-update | Native update | Replace; not compatible as-is |
| Collaboration schemas/crypto | Deferred sharing | Do not expose or claim |
| Attachment internals | Future enhancement | Do not claim lifecycle support |
| TOTP seed field | Template storage only | Do not claim code generation |
| Desktop | New product interface | ADR 0006/0007 onboarding shell integrated; development-context macOS WebKit IPC evidence exists; production packaging/platform parity incomplete |

## Parity rule

“Parity” means workflow/security outcome, not identical implementation or visual layout. Any intentional removal/renaming/behavioral difference is recorded here and in command/data matrices.
