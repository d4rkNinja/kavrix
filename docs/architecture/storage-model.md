# Storage model architecture

## Storage generations

1. Legacy v2 single-vault stores — read/migrate compatibility artifacts.
2. Database containers — multi-vault containers with per-vault key hierarchy, policy state, registry metadata, encrypted private catalog, and revision anchors.

## Backend contract

A common storage contract exposes profile identity, atomic transactions, expected-revision mutation, vault/catalog records, authorization state, revision anchors, health checks, and migration inspection. Local-file and MongoDB adapters implement it independently. The contract must not leak backend-specific behavior into business services.

Operations that need both the database record and one or more vault records use the snapshot read methods on the port. A container-backed adapter reads and parses its encrypted file once for that logical read; the returned ciphertext is still untrusted until the business service authenticates every envelope, catalog binding, and revision. Snapshot reads are an I/O optimization, not a trust boundary.

## Local files

Protected paths use owner-only creation/permissions, strict validation, bounded reads, conflict handling, and atomic publication. Platform differences require real native evidence.

## MongoDB

MongoDB is zero-knowledge storage. It stores ciphertext and minimum routing metadata only. Multi-document mutations require transactions and therefore a transaction-capable replica set. Remote non-TLS transport is rejected; localhost plaintext is the documented exception; explicit insecure transport relaxation is narrow and reviewed.

## Concurrency and integrity

Storage is authoritative across CLI/TUI/desktop processes. Use exact revisions, transactional compare-and-write, cross-process locking where needed, and HMAC revision anchors for rollback/fork detection. Do not rely on process-local state.
