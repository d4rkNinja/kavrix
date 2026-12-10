# Project workspace, run configurations, and managed execution architecture

## Status

Decision record for the complete Projects workspace redesign, the Runtime
Activity & Execution Monitor, and the global floating application shell. It
records implemented architecture only where the corresponding code and tests
exist; changing a section requires updating both the code and this record.

## Decisions locked from engine audit

### Working directories

Project and environment records store **portable relative directory segments**
only. Run configurations store an optional portable relative segment.
Absolute filesystem paths are never written into the shared encrypted vault.

A separate machine-local protected mappings file, resolved beside
`profiles.json` in the active config directory, maps
`(profileId, vaultId, projectId)` to the absolute project root on the current
computer. It contains no secrets, is owner-only, bounded, and fail-closed when
malformed. The desktop working-directory picker returns an absolute path in
memory; the frontend derives a vault-safe relative segment against the stored
local root before persistence. Execution resolution joins the local root with
relative segments in this precedence order:

1. One-time override (absolute for the current invocation, never persisted).
2. Run configuration relative segment.
3. Environment relative segment.
4. Project relative segment or local root itself.
5. No valid directory: execution is blocked with an actionable validation
   error. The Kavrix process directory is never used as a silent fallback.

Relative segments are validated as relative, component-normalized paths with
no parent traversal above the project root. Resolved directories must exist
and be directories on the current machine before spawn. Canonical paths are
recorded in execution evidence; secret values are never recorded.

### Run configurations

`RunConfigurationRecord` is a vault-owned child of a project with a stable
opaque ID, name, optional description, executable, bounded arguments, optional
relative working-directory segment, ordered environment names (1-8), optional
timeout, optional `isDefault`, revision, and timestamps. Names are unique per
project case-insensitively. Arguments are validated to never contain known
resolved secret values at plan time, exactly like ad-hoc runs. Plaintext
secrets are never persisted in run configurations.

Timeout is bounded by `MAX_TIMEOUT_MS = 86_400_000` (24 hours) in both
validation and execution invocation checks.

### Environment merge conflicts

`ExecutionConflictStrategy` supports:

- `Reject` (default): any duplicate variable name across selected
  environments fails the whole resolution closed.
- `LastWins`: later environments in the requested order override earlier
  definitions for the same variable name; the overridden source is reported
  in preflight metadata as counts, never values.

The requested environment order is preserved in execution evidence. Empty
selected environments remain part of the requested selection in previews and
records; they are not silently dropped.

### Engine preflight

`ExecutionService::preview` is the single resolver shared by dry-run,
desktop preflight, and actual execution. It returns resolved executable,
canonical working directory, environment identities in requested order,
authorized counts, source-kind counts, conflict-resolution counts, and any
blocking validation issue. Preflight performs no spawn and writes no usage
record. Actual execution re-runs the same resolver, so preflight is never
treated as authorization.

Working-directory validation is part of preflight and execution: the resolved
directory must exist and be a directory. Nonexistent or non-directory paths
fail with validation errors before spawn.

### Live processes

`run_managed` remains synchronous in this pass. There is no detached live
registry, stop, or restart API. Persisted `running`/`requested` records are
presented as unfinished records with an explicit staleness bound; the UI must
not claim confirmed liveness, elapsed-live duration, or offer process-control
actions for them. A future live registry requires its own security design
(detached supervision, restart revalidation, lifecycle ownership) and must
not be emulated by relabeling persisted records.

### Native directory picker

The existing `rfd` dependency is reused. A new purpose-scoped desktop command
returns an absolute directory chosen by the user in memory only. It is
registered through all four IPC layers. The frontend never persists the raw
absolute path into the vault; only the derived relative segment is stored,
paired with the machine-local root mapping.

## Schema version

`StructuredVaultPayload.version` extends from 4 to 5 when any of the new
fields are written. Version 5 payloads accept the additive
`runConfigurations` collection and the optional `workingDirectory` fields on
project and environment records. Older versions parse through serde defaults
(empty collection / `None`), preserving backward compatibility for reads.
Because records use `deny_unknown_fields`, older binaries reject version 5
payloads containing the new fields; this is the established fail-closed
compatibility contract and is documented rather than emulated.

Writers bump with `payload.version = payload.version.max(5)` inside the same
authenticated mutation transaction as the change.

## Floating application shell

The shell completes the partially implemented floating architecture already
present in tokens and sidebar branches. One continuous outer background owns
an integrated borderless sidebar and a single floating content surface with
consistent radius, clipping, and independent scrolling. Pages never wrap
themselves in additional floating containers. Credentials and Projects modes
share the same shell. Centered tokens own shell geometry, surfaces, radii,
typography, motion, density, and accent integration; security status colors
remain independent of the user accent. Existing persisted sidebar width,
appearance presets, titlebar drag region, and window controls are preserved.

## Runtime Activity & Execution Monitor honesty rules

- Metrics and charts are computed only from recorded executions/events.
- Denied/failed counts are lower bounds when retention eviction has dropped
  records; coverage text states retained counts and caps.
- Absence of events is never presented as proof that no activity occurred.
- Unfinished records are labeled unfinished/stale, never "running process"
  without confirmed liveness evidence.
- Process output remains bounded, redacted when captured, and separate from
  authenticated evidence; redaction is not a guarantee of secret-free output.
