# Rule 01 — Product rules

## Progressive disclosure

Simple workflows must remain simple. A beginner must be able to initialize Kavrix, create a credential, find it, use it in one command, apply a basic restriction, and create recovery material without understanding storage profiles, key hierarchies, MongoDB, policies-as-data, or cryptographic envelopes.

Advanced behavior must be available through explicit progressive disclosure: advanced CLI namespaces, guided TUI/desktop panels, and documented configuration. It must not become mandatory setup knowledge.

## Canonical terminology

Use this user-facing vocabulary everywhere:

| Term | Meaning | Do not use as a user-facing synonym |
| --- | --- | --- |
| Vault | Independently encrypted collection of credentials | database, container, store |
| Credential | Secret or collection of related secret values | item, entry, record, secret object |
| Folder | Optional organizational grouping | context, service, group |
| Field | Named typed property of a credential | value element, item field |
| Policy | Reusable authorization rule | permission entry when user-facing |
| Grant | Temporary revocable authorization | token, permission |
| Agent | External automated system requesting operations | bot, client |
| Session | Bounded application or broker session | unlock cache |
| Activity | Security-relevant event history | audit log in ordinary copy |
| Storage profile | Advanced storage connection configuration | datastore alias in beginner flows |
| Recovery kit | Independently protected recovery material | backup code |

Internal legacy schema names may remain where technically necessary, but adapters must translate them at the user boundary. Do not expose Context, Service, or Item as mandatory concepts in new CLI, TUI, desktop, or documentation workflows.

## Product boundary

Kavrix is a local-first secrets firewall, not a conventional cloud password manager. The differentiator is controlled use of credentials by applications, processes, and AI agents. Do not dilute the product into either:

- a vault editor with execution bolted on; or
- an execution wrapper with vault storage bolted on.

Credential lifecycle, authorization, execution, and audit are one product model.

## Feature honesty

Never present a stored secret type as proof of a workflow. Examples:

- storing a TOTP seed is not TOTP code generation;
- schema support for attachments is not attachment lifecycle support;
- storing SSH/cloud key material is not a complete SSH/cloud credential template workflow;
- schema presence for collaboration is not shipped sharing;
- parsing a command is not implementing its feature.

## Interface parity

CLI, TUI, and desktop expose shared capabilities and security guarantees, not identical interactions. CLI owns process exit codes, stdin scripting, and automation. TUI/desktop may use guided interaction. Every business operation must come from the same application service regardless of interface.

## Deferred expansion

Do not silently add hosted cloud, synchronization, multi-user collaboration, enterprise RBAC, fine-grained recipient sharing, full OS sandboxing, arbitrary agent interception, hardware keys, MCP server integration, or remote administration. These may appear only in explicitly marked future-scope documentation.
