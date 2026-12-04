# ADR 0009 — Desktop/MongoDB dependency license policy

**Status:** accepted for the current single-package implementation; packaging notice evidence remains required

## Context

ADR 0006 accepts Tauri as the single-package desktop runtime, and the storage architecture uses the official MongoDB driver with TLS for remote zero-knowledge storage. Those approved dependencies unavoidably introduce transitive license families that were absent from the original CLI-only scaffold:

- MPL-2.0 in unmodified Tauri/webview support crates;
- ISC and `Apache-2.0 AND ISC` in the rustls/ring TLS chain;
- CDLA-Permissive-2.0 in `webpki-roots`, which carries the certificate root data used by the MongoDB rustls chain.

The prior license allow-list predated those architectural decisions, so `cargo deny` failed even though the dependencies themselves had already been accepted architecturally.

## Decision

Permit ISC, MPL-2.0, and CDLA-Permissive-2.0 solely as reviewed transitive-license families required by the approved Tauri/webview and MongoDB/TLS dependency chains. Keep the allow-list narrow otherwise.

This decision does not authorize:

- new direct dependencies merely because they use one of these licenses;
- GPL/LGPL/AGPL/SSPL/proprietary/source-available licenses;
- modification of MPL-licensed files without a separate compliance review;
- omission of copyright or license notices from distributed artifacts;
- replacement of legal review for a commercial or redistributed release channel.

## Consequences

`cargo deny` can evaluate the approved dependency graph instead of failing on a stale CLI-only policy. Release packaging must still inventory and preserve required notices. If Tauri or MongoDB TLS dependencies are removed or replaced, these allowances should be narrowed again.
