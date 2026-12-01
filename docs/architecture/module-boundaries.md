# Module boundaries

## Rules

- `core` owns fundamental contracts only and has no outbound layer references.
- `shared` is not a miscellaneous utility dump; add only business-independent
  functionality reused by multiple layers.
- `security` owns cross-cutting secret/redaction primitives, not vault I/O.
- Feature business rules live in `modules/<feature>/`; interfaces consume the
  service interface and never clone feature rules.
- `config` never stores or transports secrets.
- `infrastructure` owns operating-system, cryptographic, storage, process,
  keychain, locking, IPC, and platform interactions behind narrow ports.
- `presentation` owns rendering and interaction, never authorization or
  persistence decisions.
- `commands` owns argument mapping and output adaptation only.
- `cli` owns centralized parsing/dispatch and process exit rendering.
- `bootstrap` owns explicit construction and dependency injection.

Visibility should be private or `pub(crate)` by default. Public API is not a
goal because this package is an application, not an internal library distribution.

## Enforcement

`python3 -B scripts/check-module-boundaries.py` rejects a workspace, nested
`crates/`, missing required layers, and direct references across forbidden edges.
The 106-route catalog test proves executable routes and folders cannot drift.
These checks are necessary but not sufficient: reviewers must still reject global
state, fake success, direct infrastructure use in business modules, and hidden
environment access.
