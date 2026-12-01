# Validation contract

## Boundary validation order

1. Transport/parse shape.
2. Size/count/depth/encoding/control-character bounds.
3. Schema/version compatibility.
4. Domain invariants.
5. Identity resolution and ambiguity checks.
6. Authorization freshness.
7. Expected revision/transaction conflicts.
8. Infrastructure/platform capability.

## Universal bounds

Validation must bound input bytes, nesting, item counts, field counts, tag counts, note sizes, argv lengths/counts, environment size/count, output capture, file sizes, queue sizes, timeouts, pagination, and frame sizes. Numeric bounds are feature-specific and must match compatibility evidence where legacy behavior is stable.

## Fail-closed behavior

Malformed UTF-8/JSON/base64/canonical bytes, unknown versions, duplicate keys where prohibited, unsupported algorithms, invalid IDs, ambiguous references, control bytes, path traversal/symlink hazards, mismatched bindings, and corrupted authentication metadata reject the operation.

## Interface validation

React/TUI may perform convenience validation for usability but cannot authorize or finalize operations. Rust services are authoritative. CLI parsing validation is not business validation.

## Canonical references

Legacy `field:` references use independently percent-encoded path components. Any new stable-ID syntax must be versioned/unambiguous and coexist without silently changing legacy interpretation.
