# Security policy

## Supported status

The Rust implementation on this branch is a Phase 1 development preview. Do
not use it to protect production secrets yet. The preserved legacy application
on the legacy `main` branch is migration evidence, not a reason to assume the
Rust scaffold is compatible or complete.

## Reporting

Please report vulnerabilities privately through the repository security
contact/process configured by the maintainer. Do not include real secrets,
passphrases, key files, MongoDB URIs, tokens, decrypted values, or personal
data in reports. Include the commit, operating system, command invocation
shape (never secret values), expected behavior, actual behavior, and a minimal
reproduction.

## Security model highlights

- Secret values must never be accepted as ordinary command-line arguments.
- Terminal output is hostile; untrusted text is control-sanitized and secret
  values are masked by default.
- Authorization, parsing, migration, storage, and recovery must fail closed.
- MongoDB is zero-knowledge storage and must never receive decryptable data.
- Process execution is process hygiene, not sandboxing; secret-bearing child
  execution uses argv arrays and never shell interpolation.
- Sensitive memory uses explicit zeroizing types where possible, while Rust,
  operating-system, allocator, terminal, keychain, crash-artifact, swap, and
  child-process copies cannot be honestly guaranteed erased.
- Kavrix does not claim protection against privileged or same-user host
  compromise, keyloggers, memory inspection, screen/clipboard capture, or a
  malicious authorized child process.

## Current preview boundary

The implemented foundation registers commands and fails unmigrated workflows
closed. It does not yet perform real vault encryption/decryption, keychain
access, storage transactions, agent brokering, backup/recovery, or interactive
TUI operation. Any future implementation that merely simulates those security
operations as successful is a critical defect.
