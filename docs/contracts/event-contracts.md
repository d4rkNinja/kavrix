# Event contracts

## Tauri/UI events

Events are asynchronous presentation signals, not secret transport and not authoritative state. They may carry operation progress, completion status, safe IDs, redacted counts, cancellation state, and error codes. They must never carry plaintext credentials, key material, passphrases, broker tokens, unredacted argv/env, or sensitive output.

## Broker/agent events

Broker protocol messages are bounded, authenticated to the session, versioned, typed, and redacted. Events include request admission/completion/failure/timeout/cancellation and authorization outcome metadata. Secret delivery is never a broker-to-agent broadcast; injection goes directly to the authorized child.

## Activity/audit events

Activity event schemas are versioned and include event kind, timestamp, actor/interface, target stable IDs where available, decision outcome, safe metadata digest/labels, and redaction markers. They exclude plaintext secrets and sensitive arguments. Local bounded retention is documented honestly.

## Terminal output events

TUI redraw/input events are implementation-internal. Persistent output contracts must be control-sanitized and honor no-color/ASCII/reduced-motion modes. Terminal restoration is part of lifecycle correctness.
