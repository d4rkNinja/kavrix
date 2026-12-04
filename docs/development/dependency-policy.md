# Dependency policy

Kavrix has one package manifest. Internal Kavrix modules never have independent
dependency configuration or path dependencies.

Direct dependencies are exact pins only in the root `Cargo.toml`. Features must
remain minimal and justified. Current direct dependencies cover the approved
single-package surfaces: CLI parsing/terminal interaction, serde contracts,
error/secret handling, reviewed cryptography, MongoDB storage, protected
filesystem/platform operations, and the ADR-approved Tauri/rfd desktop boundary.
Do not add an async runtime, additional cryptography library, storage driver,
keychain library, TUI dependency, or desktop plugin without an ADR explaining
the concrete integration and security trade-off.

`tauri-build` is a build dependency only. It generates the compile-time Tauri
context, capability/ACL metadata, and app-command permissions for the approved
single-package desktop shell; it is not a business-logic dependency.

`cargo deny --locked check all` enforces advisories, licenses, duplicate-version
policy, registry sources, and default-feature warnings. Warnings are review
signals; do not silence them without recording rationale. Cargo audit and deny
versions used in CI must be documented and kept consistent with local evidence.

## License policy

The allowed-license list is intentionally narrow. It includes permissive MIT,
ISC, Apache-2.0, BSD, CC0-1.0, Unicode-3.0, and Zlib licenses, plus MPL-2.0
and CDLA-Permissive-2.0 under ADR 0009. MPL-2.0 is admitted only because
unmodified transitive Tauri/webview artifacts require it; it is a file-level
weak-copyleft license. ISC and CDLA-Permissive-2.0 are admitted because the
rustls/ring/webpki-roots TLS chain used by the MongoDB driver requires them.
These additions do not authorize new direct dependencies. Any future copyleft,
reciprocal, network-copyleft, proprietary, source-available, or unknown license
remains a release blocker unless explicitly reviewed.

Release packaging must preserve required copyright/license notices for all
distributed dependencies. Passing `cargo deny` is license-policy evidence only;
it is not by itself proof that installer artifacts contain the required notice
set.
