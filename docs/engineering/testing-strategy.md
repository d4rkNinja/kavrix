# Testing strategy

The test pyramid starts with domain/service invariants and extends to real boundaries. Compatibility fixtures are mandatory for data/crypto/CLI claims. Integration evidence must use real local filesystem behavior, transaction-capable MongoDB, real child processes, native keychains, native Windows/macOS/Linux platforms, terminal/webview harnesses, and packaging artifacts where those claims are made.

Minimum negative categories: malformed input, wrong key/passphrase, tamper/context swap, rollback/fork, ambiguity, overwrite conflict, expiry/revocation/exhaustion, concurrent final-use consumption, cancellation, output/input overflow, plaintext leakage, control injection, and interface-equivalence divergence.

Record evidence limits. Mocks are design tests, not proof of external behavior.


## Repository-local artifact isolation

All temporary test data, generated fixtures, onboarding artifacts, lock files, protected files, and integration-test working directories must be created below the repository, normally under `target/kavrix-test-tmp/` with a unique subdirectory per test. Tests must clean those directories on success and make best-effort cleanup on failure. Tests must not write to the real user home directory, real platform configuration directories, arbitrary system temporary directories, or any other location outside the repository. Production default paths may be represented as path values in pure unit tests, but no test may touch those paths.
