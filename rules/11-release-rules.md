# Rule 11 — Release rules

## Authorization

Do not push, tag, publish, create a GitHub release, or upload artifacts without explicit user authorization.

## Release readiness gates

A production release claim requires, at minimum:

- all formatting, compile, lint, test, release-build, boundary, audit, and dependency-policy gates;
- compatibility fixture validation;
- CLI contract matrix;
- migration and rollback evidence;
- real MongoDB transaction evidence when MongoDB support is claimed;
- real native keychain evidence when session unlock is claimed;
- real Windows/macOS/Linux evidence for platform claims;
- package integrity, artifact hash, provenance, and update-authenticity validation;
- documentation of intentional compatibility deviations;
- no fake success paths or unmitigated critical security review findings.

## Native distribution

The legacy npm self-update mechanism does not translate automatically to native Rust distribution. The replacement channel must verify update authenticity, protect rollback, avoid credential-bearing configuration, and document platform-specific installation behavior.

## Artifact contents

Artifacts must not include real secrets, user vaults, private keys, protected fixtures, caches, logs, environment files, or machine-specific state. Synthetic fixtures must be clearly synthetic.

## Status honesty

Release notes must distinguish implemented, verified, changed, deprecated, deferred, and known-limitation behavior. A missing platform or integration gate means the corresponding claim is not release-ready.
