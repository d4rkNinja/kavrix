# Request and response type rules

## Request types

- Strongly typed IDs (`VaultId`, `CredentialId`, `FieldId`, `GrantId`, `PolicyId`, `ProfileId`, `SessionId`) instead of strings where identity matters.
- Secret values use zeroizing secret containers at service boundaries.
- Mutations include expected revision or an explicit conflict policy.
- Interface adapters convert names/paths into typed identity-resolution requests; security-sensitive ambiguity fails closed.
- Input enums are exhaustive and versioned where persisted/transferred.

## Response types

- Redacted summaries by default.
- Secret-bearing responses are separate explicit operations/types.
- Responses include enough safe metadata for interface rendering without exposing ciphertext internals.
- Error payload has stable code, exit/interface mapping, safe message, and optional redacted details.

## Serialization

- Canonical persisted bytes follow the owning format specification exactly.
- Machine output uses compact UTF-8 JSON without ambiguous duplicate keys.
- Control characters are escaped/sanitized.
- DTO evolution is additive where possible; breaking changes require versioned contracts and migration notes.

## Cross-interface reuse

CLI, TUI, desktop, and tests use the same domain request/response definitions or generated equivalents. Interface-specific formatting types must not duplicate validation or business interpretation.
