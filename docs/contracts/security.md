# Security-management contract

**Status:** implementation contract for centralized inspection and verification.

## Operations

| Contract | Shared service | Behavior |
|---|---|---|
| `security_status` / `OP-SECURITY-001` | `SecurityService::status` | read-only structural status and warnings; no authentication claim |
| `security_inspect` / `OP-SECURITY-002` | `SecurityService::inspect` | static suite plus structural database/key/anchor inspection |
| `security_verify` / `OP-SECURITY-003` | `SecurityService::verify_integrity` | authenticated catalog/vault/anchor verification through KeyService |
| `security_crypto` / `OP-SECURITY-004` | `SecurityService::crypto_information` | fixed algorithm sizes, envelope versions, admitted KDF bounds |
| `security_integrity` | `SecurityService::verify_integrity` | same authenticated integrity operation; no duplicate implementation |

## Output restrictions

Security responses may include algorithm names, parameter bounds, format versions, public identifiers, protected-file status, verification booleans, revisions, vault counts, and warnings. They must never include raw keys, derived keys, passphrases, decrypted credentials, portable/recovery material, or reusable authentication material. Status distinguishes `not-run`, passed, failed, and unavailable rather than using percentage security scores.

## Interface adapter requirements

All CLI, TUI, and desktop adapters invoke the same Rust services. JavaScript/TypeScript never performs cryptography. Interface code may collect paths/passphrases and render DTOs only.
