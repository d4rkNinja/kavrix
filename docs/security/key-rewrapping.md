# Key rewrapping

**Status:** implemented for owner-key passphrase change and protected copies.

Rewrapping changes only the passphrase-derived protection around the existing 32-byte portable key. It uses a fresh Argon2id salt and fresh XChaCha20 nonce, validates candidate armor, atomically replaces the protected source file, reads it back, authenticates it, and verifies the database context.

It is not database root-key rotation, not vault root-key rotation, and not revocation of separate copies. Old independently copied protected key files may retain equivalent authority according to the slot architecture. Interfaces must state this plainly.

Root rotation would require a separately reviewed migration covering every encrypted record, catalog, vault wrapping, anchor, recovery slot, share key, interruption recovery, and retirement behavior.
