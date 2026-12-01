# Agent security

Agents are external automated systems, not trusted principals with vault access. They request named authorized operations through a local broker. The broker evaluates live policy/grant state, enforces exact operation restrictions and budgets, injects secrets directly into the authorized child, and records sanitized activity.

## Controls

Session-specific broker authentication, bounded request sizes/queues/rate/timeouts, atomic per-session usage budgets, live stored denies, confirmation where required, executable fingerprints, exact argv/cwd constraints, session cleanup, and redacted output/audit.

## Non-claims

No arbitrary command interception, full agent sandboxing, protection against same-user host compromise, or prevention of misuse by an authorized child. A compromised agent may misuse operations it is explicitly granted; least privilege and short budgets reduce but do not eliminate that risk.
