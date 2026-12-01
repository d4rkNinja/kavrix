# Incident or blocker pipeline

1. Reproduce reliably and capture exact evidence.
2. Identify owning feature/service/boundary and security impact.
3. Stop work that would worsen or hide the issue.
4. Create a minimal failing test or fixture where possible.
5. Fix root cause in the owning layer; do not patch interfaces independently.
6. Re-run negative/positive/regression evidence.
7. Update docs/status/decisions and handoff.

If blocked by missing authority, credentials, platform access, or an unresolved product/security conflict, mark the feature blocked and report exact required input. Do not silently drop the task.
