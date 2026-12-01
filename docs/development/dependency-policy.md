# Dependency policy

Kavrix has one package manifest. Internal Kavrix modules never have independent
dependency configuration or path dependencies.

Current direct dependencies are exact pins only: `clap`, `serde`, `serde_json`,
`thiserror`, and `zeroize`. Features must remain minimal and justified. Do not
add an async runtime, cryptography library, storage driver, keychain library, or
TUI dependency without an ADR explaining the concrete integration and security
trade-off.

`cargo deny --locked check all` enforces advisories, licenses, duplicate-version
policy, registry sources, and default-feature warnings. Warnings are review
signals; do not silence them without recording rationale. Cargo audit and deny
versions used in CI must be documented and kept consistent with local evidence.
