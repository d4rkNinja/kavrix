# Rule 09 — Testing rules

## Test philosophy

Tests must prove behavior at the boundary they claim to prove. Use synthetic credentials, temporary storage, disposable databases, and isolated homes. Never use real user credentials, production databases, unrestricted host secrets, or live recovery material.

## Required categories

Depending on feature scope, require:

- domain invariant tests;
- service operation tests;
- cryptographic known-answer tests;
- legacy cryptographic compatibility vectors;
- local storage integration tests;
- real MongoDB transaction integration tests;
- authorization regression tests;
- concurrent grant consumption tests;
- broker authentication and bounds tests;
- session expiration tests;
- rollback/tamper detection tests;
- CLI contract tests;
- Tauri IPC security tests;
- React contract tests;
- TUI state/interaction tests;
- migration tests;
- backup/recovery tests;
- native cross-platform tests;
- performance benchmarks.

## Negative and adversarial coverage

Security features require malformed input, wrong-key/passphrase, tampering, context swaps, rollback/fork, expiration, revocation, exhaustion, conflict, cancellation, oversized input/output, and plaintext-canary tests where applicable.

## Interface equivalence

Equivalent CLI, TUI, and desktop operations must produce the same business outcomes and authorization decisions. Interface tests may differ in interaction mechanics but must not weaken shared service validation.

## Evidence limitations

Record what each test does not prove. Do not substitute unit doubles for real MongoDB, native keychain, Windows ACL/process, terminal, packaging, migration, or restore evidence.
