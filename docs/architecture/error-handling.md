# Error handling architecture

## Typed errors

Module boundaries use typed errors. Interface adapters map them once into stable CLI exit codes, TUI errors, or desktop IPC errors. Do not use stringly typed errors for control flow.

## Fail closed

Malformed input, corruption, ambiguity, authorization uncertainty, unavailable authority, conflicts, cancellation, and unsupported security behavior deny the operation. Do not continue with partial plaintext, half-applied policy, or unauthenticated state.

## Error envelope

CLI JSON errors use the documented stable envelope. Human errors are concise, redacted, control-sanitized, and actionable. Error messages must not leak secrets, authentication oracles, broker tokens, credential values, or sensitive path details beyond the user’s own explicit input.

## Cancellation and partial completion

Operations define transaction boundaries. Cancellation before commit leaves no active partial mutation; backend limitations are documented and reconciled. Errors include safe conflict/expected-revision information where useful.

## Panic policy

No uncontrolled production panics. Internal invariants may panic only where continuing would be unsafe and no typed recovery is meaningful; tests should prevent these paths. `unwrap`/`expect` is not a substitute for validation.
