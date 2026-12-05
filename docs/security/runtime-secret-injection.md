# Runtime secret injection and environment security

## Trust boundaries

- The encrypted vault payload is trusted storage; plaintext exists only inside the unlocked Kavrix process.
- The launched child process is untrusted with respect to the secrets it receives. It can log, transmit, or re-export them.
- The Tauri webview is untrusted relative to Rust. It receives only narrowly projected metadata (and explicit sanitized child output for an authorized run), never a decrypted environment map.
- Terminal output is hostile and is sanitized before rendering.
- Project configuration files (`kavrix.yaml`/`.json`) are untrusted, non-secret routing metadata. They never grant authority or silently select a project/environment.

## Injection model

`kavrix run` performs temporary, single-command, process-scoped injection. The child is launched with an argv array and `env_clear()`, then a documented minimal baseline (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `TMPDIR`, `TEMP`, `TMP`, `SystemRoot` where present) plus only the resolved environment variables. Kavrix does not inherit unrelated parent environment variables, does not modify the parent environment, and does not write a plaintext `.env` file.

Executable resolution happens against the same PATH value that the child receives. Loader/interpreter override variables (`LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS`, ...) are not inherited because the environment is cleared and allowlisted.

Direct values are resolved from the decrypted payload. Credential references resolve through the credential projection and enforce the referenced field's reveal policy: `never` fails closed, `confirm` requires explicit confirmation, and reauthentication restrictions apply. An environment policy never bypasses an underlying credential restriction.

## Agent execution

`--agent` is not an analytics label. Because authenticated broker/session/agent authorization is not implemented in this engine, agent-mode execution fails closed with a typed error. It must not be emulated, and removing `--agent` inside a broker-managed context must not bypass that context's restrictions. See `docs/security/threat-model.md` and the agent feature specification for the planned boundary.

## Process lifecycle limits

Execution is process hygiene, not sandboxing. On Unix, direct-child/process-group cleanup is bounded by platform behavior; detached descendants, daemonization, and same-user process inspection cannot always be prevented or terminated. PID-only termination is unsafe because of PID reuse, so any future termination workflow must validate process identity and execution ownership. A crash after spawn may leave a truthful non-terminal record; it is never reported as successful completion.

Secrets already delivered to a child cannot be revoked. An authorized agent or user who can modify application code can cause that application to disclose injected secrets.

## Usage privacy

Usage records store metadata only: identities, revisions, labels, timings, sanitized executable/arguments, counts, status, exit code, and failure classification. They never store environment values, credentials, passphrases, keys, tokens, stdout/stderr, or secret-bearing connection URIs. Arguments matching resolved secret values are rejected before spawn. Working directories and project/environment names are private metadata and are encrypted at rest inside the vault payload.

Retention is bounded (2,000 events, 500 executions, 128 trace events per execution). No remote telemetry exists.

## Residual risks and non-claims

- Not protected against privileged or same-user host compromise, memory inspection, keyloggers, screen/clipboard capture, swap/crash artifacts, or malicious authorized child processes.
- Non-secret values are still encrypted at rest but are injected into the child like any other variable.
- Cross-platform process behavior (Windows Job Objects, signal semantics) is not claimed without native evidence.
