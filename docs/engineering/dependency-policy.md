# Dependency policy

Use exact versions and one committed lockfile. Minimize enabled features/transitives. Evaluate license, maintenance, MSRV/edition compatibility, platform support, synchronous architecture fit, security advisories, binary size/startup cost, and necessity. Prefer versions with ecosystem scrutiny; avoid floating/latest/unbounded requirements.

Security-critical dependencies require reviewed implementation and replacement risk assessment. Do not add async runtimes, web frameworks, databases, keychain crates, terminal crates, or UI frameworks until the owning architecture decision approves them. `cargo audit` and `cargo deny` are release gates.


## Desktop frontend dependencies

`desktop/frontend/package.json` and `desktop/frontend/package-lock.json` follow the same exact-version/lockfile rule for the approved presentation workspace. Do not use floating `latest`, `*`, or unbounded ranges. Keep shadcn CLI/tooling in development dependencies when it is not runtime application code. Node/npm is not approved outside `desktop/frontend/` without a new architectural decision.

Frontend dependency review must consider bundle size, maintenance, license, accessibility behavior, webview security, install scripts, and whether a component can be implemented as a composition over existing shadcn/ui primitives instead of adding another dependency.
