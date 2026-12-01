//! Static stdin-frame reference output.

pub(crate) const CONTRACTS: &[(&str, &str)] = &[
    (
        "init",
        "passphrase, passphrase-confirm[, recovery-passphrase, recovery-passphrase-confirm when --recovery-file]",
    ),
    (
        "init --legacy",
        "[mongodb-url,] passphrase, passphrase-confirm",
    ),
    (
        "add",
        "[mongodb-url with --database-url-stdin,] passphrase, value",
    ),
    ("get", "[mongodb-url with --database-url-stdin,] passphrase"),
    ("ls", "[mongodb-url with --database-url-stdin,] passphrase"),
    (
        "view",
        "[mongodb-url with --database-url-stdin,] passphrase",
    ),
    (
        "stats",
        "[mongodb-url with --database-url-stdin,] passphrase",
    ),
    ("has", "[mongodb-url with --database-url-stdin,] passphrase"),
    ("rm", "[mongodb-url with --database-url-stdin,] passphrase"),
    ("mv", "[mongodb-url with --database-url-stdin,] passphrase"),
    (
        "doctor",
        "[mongodb-url with --database-url-stdin,] passphrase",
    ),
    (
        "doctor health",
        "[mongodb-url with --database-url-stdin,] passphrase",
    ),
    ("recovery create", "key-passphrase, recovery-passphrase"),
    ("recovery verify", "recovery-passphrase"),
    (
        "recovery use",
        "recovery-passphrase, new-key-passphrase, new-key-passphrase-confirm",
    ),
    ("recovery revoke", "key-passphrase"),
    ("recovery status", "(none; reads no secrets)"),
    (
        "key copy",
        "source-passphrase, new-passphrase, new-passphrase-confirm",
    ),
    (
        "key rewrap",
        "old-passphrase, new-passphrase, new-passphrase-confirm",
    ),
    (
        "db init",
        "[mongodb-url,] label, passphrase, passphrase-confirm",
    ),
    ("db status", "[mongodb-url,] passphrase"),
    ("db key status", "[mongodb-url,] passphrase"),
    ("db doctor health", "[mongodb-url,] passphrase"),
    ("db vault create", "[mongodb-url,] passphrase, label"),
    ("db vault list", "[mongodb-url,] passphrase"),
    ("db vault status", "[mongodb-url,] passphrase"),
    ("db vault rename", "[mongodb-url,] passphrase, label"),
    (
        "db vault remove",
        "[mongodb-url,] passphrase, \"REMOVE <vaultId>\"",
    ),
    ("db vault use", "[mongodb-url,] passphrase"),
    (
        "db key create",
        "[mongodb-url,] passphrase, share-passphrase, share-passphrase-confirm",
    ),
    (
        "db recovery create",
        "[mongodb-url,] passphrase, rec-passphrase, rec-passphrase-confirm",
    ),
    (
        "db recovery verify",
        "[mongodb-url,] passphrase, rec-passphrase",
    ),
    ("db recovery status", "[mongodb-url,] passphrase"),
    ("db recovery revoke", "[mongodb-url,] passphrase"),
    (
        "db recovery use",
        "routing frames, then recovery-passphrase, new-passphrase, new-passphrase-confirm",
    ),
    ("field set", "[mongodb-url,] passphrase, value"),
    ("note add", "[mongodb-url,] passphrase, note-content"),
    ("policy mode", "[mongodb-url,] passphrase"),
    ("grant create", "[mongodb-url,] passphrase"),
    ("audit", "[mongodb-url,] passphrase"),
    ("run", "[mongodb-url,] passphrase"),
    (
        "backup create",
        "backup-passphrase, backup-passphrase-confirm",
    ),
    ("backup verify", "backup-passphrase"),
    ("backup restore", "backup-passphrase"),
    (
        "backup restore-firewall",
        "[mongodb-url with --database-url-stdin,] passphrase, archive-passphrase",
    ),
    (
        "import env",
        "[mongodb-url with --database-url-stdin,] passphrase",
    ),
    (
        "import archive",
        "[mongodb-url with --database-url-stdin,] passphrase, archive-passphrase",
    ),
    (
        "export",
        "[mongodb-url with --database-url-stdin,] passphrase, archive-passphrase, archive-passphrase-confirm",
    ),
    (
        "generate",
        "[mongodb-url with --database-url-stdin,] passphrase (only when storing under a name; --reveal reads no secrets)",
    ),
];

pub(crate) fn render_all() -> String {
    let mut output =
        String::from("Stdin frame contracts (--*-stdin flows read one frame per line):\n\n");
    for (command, frames) in CONTRACTS {
        output.push_str("  kavrix ");
        output.push_str(command);
        output.push_str("\n    ");
        output.push_str(frames);
        output.push('\n');
    }
    output.push_str("\nBracketed frames apply only to the MongoDB datastore.\n");
    output
}

pub(crate) fn render_one(command: &str) -> Option<String> {
    CONTRACTS
        .iter()
        .find(|(candidate, _)| *candidate == command)
        .map(|(candidate, frames)| format!("kavrix {candidate}\n  Frames: {frames}\n"))
}
