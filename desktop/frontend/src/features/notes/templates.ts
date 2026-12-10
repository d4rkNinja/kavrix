/**
 * Client-side note templates. A template only seeds the editor buffer with
 * editable Markdown text; nothing is persisted until the operator saves, and
 * templates never contain credential values. Secrets belong in credential
 * fields — a template may point at a credential by describing where it lives,
 * never by embedding a plaintext secret or a resolvable credential reference.
 */
export interface NoteTemplate {
  id: string
  label: string
  description: string
  content: string
}

export const NOTE_TEMPLATES: NoteTemplate[] = [
  {
    id: "blank",
    label: "Blank note",
    description: "Start from an empty page.",
    content: "",
  },
  {
    id: "account-recovery",
    label: "Account recovery instructions",
    description: "Recovery steps for an important account. References credentials by name only.",
    content: `# Account recovery

## Account

- Service:
- Account identifier:

## Recovery steps

1. Open the service sign-in page.
2. Choose account recovery.
3. Complete the verification challenge.

## Where the recovery codes live

Reference the owning credential by its vault name (for example, the entry whose
name ends in "recovery codes"). Do not paste codes into this note.

- [ ] Recovery codes located
- [ ] Backup contact verified
- [ ] Session list reviewed (revoke unknown sessions)
`,
  },
  {
    id: "server-documentation",
    label: "Server documentation",
    description: "Hosts, services, and operational notes for one server.",
    content: `# Server documentation

## Overview

- Hostname:
- Role:
- Location / provider:

## Running services

| Service | Port | Managed by |
| --- | --- | --- |
|  |  |  |

## Notes

Access credentials are stored in the vault, not in this note.

## Maintenance

- [ ] Operating system patched
- [ ] Backups verified
- [ ] Monitoring healthy
`,
  },
  {
    id: "deployment-checklist",
    label: "Deployment checklist",
    description: "Pre-flight, deploy, and rollback steps.",
    content: `# Deployment checklist

## Pre-flight

- [ ] Changes reviewed
- [ ] Backups taken
- [ ] Rollback plan confirmed

## Deploy

1.
2.
3.

## Verify

- [ ] Health checks pass
- [ ] Smoke test completed

## Rollback

Steps to revert if verification fails:

1.
2.
`,
  },
  {
    id: "incident-response",
    label: "Incident response notes",
    description: "Timeline and actions for an incident.",
    content: `# Incident response

## Summary

- Started:
- Severity:
- Owner:

## Timeline

| Time | Event |
| --- | --- |
|  |  |

## Actions taken

1.
2.

## Follow-ups

- [ ]
- [ ]
`,
  },
  {
    id: "private-documentation",
    label: "Private documentation",
    description: "Free-form private notes.",
    content: `# Private documentation

## Context



## Details



## References

- Vault credential names only; never paste secrets here.
`,
  },
]
