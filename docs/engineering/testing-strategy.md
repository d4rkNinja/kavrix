# Testing strategy

The test pyramid starts with domain/service invariants and extends to real boundaries. Compatibility fixtures are mandatory for data/crypto/CLI claims. Integration evidence must use real local filesystem behavior, transaction-capable MongoDB, real child processes, native keychains, native Windows/macOS/Linux platforms, terminal/webview harnesses, and packaging artifacts where those claims are made.

Minimum negative categories: malformed input, wrong key/passphrase, tamper/context swap, rollback/fork, ambiguity, overwrite conflict, expiry/revocation/exhaustion, concurrent final-use consumption, cancellation, output/input overflow, plaintext leakage, control injection, and interface-equivalence divergence.

Record evidence limits. Mocks are design tests, not proof of external behavior.
