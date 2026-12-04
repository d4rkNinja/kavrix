//! Adversarial codec and revision-anchor tests for KAV-KEY-001/KAV-STOR-001.
//!
//! These tests use only synthetic keys, passphrases, anchors, and armor. They
//! exercise the real reviewed AEAD/HMAC/HKDF backend for authentication cases;
//! the payload-schema matrix uses a bounded test double for Argon2 solely to
//! avoid repeating the 64 MiB KDF for every malformed plaintext shape.

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::infrastructure::crypto::RustCryptoPrimitives;
use crate::modules::database::anchor::verify_anchor_file_against_observed;
use crate::modules::database::crypto::DatabaseCryptoError;
use crate::modules::database::documents::revision_anchor_metadata;
use crate::modules::database::factory::build_revision_anchor;
use crate::modules::database::keyfile::{
    KEYFILE_AAD_DOMAIN, KEYFILE_BEGIN, KEYFILE_END, KEYFILE_MAX_BYTES, KEYFILE_PROTECTION,
    KeyFileError, KeyFilePayloadKind, LOCAL_SHARE_FORMAT_VERSION, OWNER_FORMAT_VERSION,
    PassphraseDerivation, open_key_file_rich, parse_key_file, serialize_key_file,
    serialize_local_share_key_file,
};
use crate::security::crypto::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, CryptoError, CryptoPrimitives, KEY_BYTES,
    argon2id_parameters_supported,
};
use crate::security::secrets::SecretBytes;
use crate::shared::serialization::{canonical_json, decode_base64url_exact, encode_base64url};
use crate::shared::validation::MAX_LEGACY_SAFE_REVISION;

const PASSPHRASE: &[u8] = b"adversarial-test-passphrase";
const DATABASE_ID: &str = "db_adversarial";
const OTHER_DATABASE_ID: &str = "db_adversarial_other";
const KEY_SLOT_ID: &str = "slot_adversarial";
const OTHER_KEY_SLOT_ID: &str = "slot_adversarial_other";
const VAULT_ID: &str = "vault_adversarial";
const PORTABLE_KEY: [u8; KEY_BYTES] = [0x42; KEY_BYTES];

fn digest(byte: u8) -> String {
    encode_base64url(&[byte; 32])
}

fn fixed_derivation() -> PassphraseDerivation {
    PassphraseDerivation {
        salt: [0x5a; 16],
        memory_kib: 65_536,
        passes: 3,
        parallelism: 4,
    }
}

fn armor_bytes(
    format_version: u32,
    database_id: &str,
    key_slot_id: &str,
    derivation: &str,
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Vec<u8> {
    format!(
        "{KEYFILE_BEGIN}\nVersion: {format_version}\nDatabase-ID: {database_id}\nKey-ID: {key_slot_id}\nProtection: {KEYFILE_PROTECTION}\nDerivation: {derivation}\nNonce: {}\nCiphertext: {}\nTag: {}\n{KEYFILE_END}\n",
        encode_base64url(nonce),
        encode_base64url(ciphertext),
        encode_base64url(tag),
    )
    .into_bytes()
}

fn synthetic_owner_armor() -> Vec<u8> {
    armor_bytes(
        OWNER_FORMAT_VERSION,
        DATABASE_ID,
        KEY_SLOT_ID,
        &fixed_derivation().encode(),
        &[0x11; AEAD_NONCE_BYTES],
        &[0x42; KEY_BYTES],
        &[0x24; AEAD_TAG_BYTES],
    )
}

fn armor_lines(bytes: &[u8]) -> Vec<String> {
    let text = std::str::from_utf8(bytes).expect("test armor is ASCII");
    text.strip_suffix('\n')
        .expect("test armor ends in LF")
        .split('\n')
        .map(str::to_string)
        .collect()
}

fn armor_from_lines(lines: &[String]) -> Vec<u8> {
    format!("{}\n", lines.join("\n")).into_bytes()
}

fn header_value(bytes: &[u8], name: &str) -> String {
    let prefix = format!("{name}: ");
    armor_lines(bytes)
        .into_iter()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_string))
        .expect("header must exist")
}

fn replace_header(bytes: &[u8], name: &str, value: &str) -> Vec<u8> {
    let prefix = format!("{name}: ");
    let mut lines = armor_lines(bytes);
    let index = lines
        .iter()
        .position(|line| line.starts_with(&prefix))
        .expect("header must exist");
    lines[index] = format!("{prefix}{value}");
    armor_from_lines(&lines)
}

fn flip_encoded_header(bytes: &[u8], name: &str, exact_len: usize) -> Vec<u8> {
    let value = header_value(bytes, name);
    let mut decoded = decode_base64url_exact(&value, exact_len).expect("header decodes");
    decoded[0] ^= 0x01;
    replace_header(bytes, name, &encode_base64url(&decoded))
}

fn valid_bootstrap_anchor(database_id: &str) -> Value {
    json!({
        "databaseId": database_id,
        "databaseRevision": 2,
        "catalogMetadataDigest": digest(0xa1),
        "vaultHeads": {
            VAULT_ID: {
                "revision": 3,
                "metadataDigest": digest(0xb2),
            }
        }
    })
}

fn share_payload(anchor: Option<&Value>) -> Vec<u8> {
    let anchor_bytes = anchor.map_or_else(Vec::new, |value| {
        canonical_json(value)
            .expect("anchor canonical JSON")
            .into_bytes()
    });
    let mut payload = Vec::with_capacity(5 + KEY_BYTES + anchor_bytes.len());
    payload.push(u8::from(anchor.is_some()));
    payload.extend_from_slice(
        &u32::try_from(anchor_bytes.len())
            .expect("test anchor length fits u32")
            .to_be_bytes(),
    );
    payload.extend_from_slice(&PORTABLE_KEY);
    payload.extend_from_slice(&anchor_bytes);
    payload
}

fn share_payload_with_anchor_bytes(has_anchor: u8, declared_len: u32, anchor: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(5 + KEY_BYTES + anchor.len());
    payload.push(has_anchor);
    payload.extend_from_slice(&declared_len.to_be_bytes());
    payload.extend_from_slice(&PORTABLE_KEY);
    payload.extend_from_slice(anchor);
    payload
}

/// Test-only crypto boundary for malformed plaintext payloads. AEAD, HMAC,
/// HKDF, SHA-256, and randomness delegate to the reviewed backend; Argon2 is
/// replaced by a deterministic SHA-256 test vector so the codec matrix stays
/// bounded. This type is never used as KDF security evidence.
struct CodecTestCrypto {
    inner: RustCryptoPrimitives,
}

impl CodecTestCrypto {
    fn new() -> Self {
        Self {
            inner: RustCryptoPrimitives::new(),
        }
    }
}

impl CryptoPrimitives for CodecTestCrypto {
    fn fill_random(&self, buffer: &mut [u8]) -> Result<(), CryptoError> {
        self.inner.fill_random(buffer)
    }

    fn xchacha20poly1305_seal(
        &self,
        key: &[u8],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; AEAD_TAG_BYTES]), CryptoError> {
        self.inner
            .xchacha20poly1305_seal(key, nonce, aad, plaintext)
    }

    fn xchacha20poly1305_open(
        &self,
        key: &[u8],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<SecretBytes, CryptoError> {
        self.inner
            .xchacha20poly1305_open(key, nonce, aad, ciphertext, tag)
    }

    fn argon2id_derive(
        &self,
        passphrase: &[u8],
        salt: &[u8],
        memory_kib: u32,
        passes: u32,
        parallelism: u32,
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError> {
        if output_len != KEY_BYTES
            || salt.len() != 16
            || !argon2id_parameters_supported(memory_kib, passes, parallelism)
        {
            return Err(CryptoError::InvalidInput);
        }
        let mut material = Zeroizing::new(Vec::with_capacity(passphrase.len() + salt.len() + 16));
        material.extend_from_slice(passphrase);
        material.extend_from_slice(salt);
        material.extend_from_slice(&memory_kib.to_le_bytes());
        material.extend_from_slice(&passes.to_le_bytes());
        material.extend_from_slice(&parallelism.to_le_bytes());
        material.extend_from_slice(
            &u32::try_from(output_len)
                .expect("test output length fits u32")
                .to_le_bytes(),
        );
        let digest = self.inner.sha256(&material);
        Ok(SecretBytes::from_slice(&digest))
    }

    fn hkdf_sha256(
        &self,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError> {
        self.inner.hkdf_sha256(ikm, salt, info, output_len)
    }

    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> Result<[u8; 32], CryptoError> {
        self.inner.hmac_sha256(key, message)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.inner.sha256(data)
    }
}

/// Counts Argon2 calls so tests can prove malicious parameters are rejected
/// before the KDF boundary is reached.
struct Argon2GuardCrypto {
    inner: RustCryptoPrimitives,
    argon2_calls: AtomicUsize,
}

impl Argon2GuardCrypto {
    fn new() -> Self {
        Self {
            inner: RustCryptoPrimitives::new(),
            argon2_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.argon2_calls.load(Ordering::SeqCst)
    }
}

impl CryptoPrimitives for Argon2GuardCrypto {
    fn fill_random(&self, buffer: &mut [u8]) -> Result<(), CryptoError> {
        self.inner.fill_random(buffer)
    }

    fn xchacha20poly1305_seal(
        &self,
        key: &[u8],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; AEAD_TAG_BYTES]), CryptoError> {
        self.inner
            .xchacha20poly1305_seal(key, nonce, aad, plaintext)
    }

    fn xchacha20poly1305_open(
        &self,
        key: &[u8],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<SecretBytes, CryptoError> {
        self.inner
            .xchacha20poly1305_open(key, nonce, aad, ciphertext, tag)
    }

    fn argon2id_derive(
        &self,
        _passphrase: &[u8],
        _salt: &[u8],
        _memory_kib: u32,
        _passes: u32,
        _parallelism: u32,
        _output_len: usize,
    ) -> Result<SecretBytes, CryptoError> {
        self.argon2_calls.fetch_add(1, Ordering::SeqCst);
        Err(CryptoError::InvalidInput)
    }

    fn hkdf_sha256(
        &self,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError> {
        self.inner.hkdf_sha256(ikm, salt, info, output_len)
    }

    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> Result<[u8; 32], CryptoError> {
        self.inner.hmac_sha256(key, message)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.inner.sha256(data)
    }
}

fn seal_share_payload_for_test(
    crypto: &CodecTestCrypto,
    database_id: &str,
    payload: &[u8],
) -> Vec<u8> {
    let derivation = fixed_derivation();
    let encoded_derivation = derivation.encode();
    let kek = crypto
        .argon2id_derive(
            PASSPHRASE,
            &derivation.salt,
            derivation.memory_kib,
            derivation.passes,
            derivation.parallelism,
            KEY_BYTES,
        )
        .expect("test KDF vector");
    let nonce_bytes = crypto.random_bytes(AEAD_NONCE_BYTES).expect("test nonce");
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(nonce_bytes.expose_secret());
    let aad = canonical_json(&json!({
        "domain": KEYFILE_AAD_DOMAIN,
        "format": KEYFILE_BEGIN,
        "version": LOCAL_SHARE_FORMAT_VERSION,
        "databaseId": database_id,
        "keySlotId": KEY_SLOT_ID,
        "protection": KEYFILE_PROTECTION,
        "derivation": encoded_derivation,
    }))
    .expect("AAD canonical JSON")
    .into_bytes();
    let (ciphertext, tag) = crypto
        .xchacha20poly1305_seal(kek.expose_secret(), &nonce, &aad, payload)
        .expect("seal test payload");
    armor_bytes(
        LOCAL_SHARE_FORMAT_VERSION,
        database_id,
        KEY_SLOT_ID,
        &encoded_derivation,
        &nonce,
        &ciphertext,
        &tag,
    )
}

fn anchor_heads(entries: &[(&str, u64, u8)]) -> Map<String, Value> {
    entries
        .iter()
        .map(|(vault_id, revision, digest_byte)| {
            (
                (*vault_id).to_string(),
                json!({
                    "revision": revision,
                    "metadataDigest": digest(*digest_byte),
                }),
            )
        })
        .collect()
}

fn anchor_metadata(
    database_id: &str,
    database_revision: u64,
    catalog_digest_byte: u8,
    heads: &Map<String, Value>,
) -> Value {
    revision_anchor_metadata(
        database_id,
        database_revision,
        &digest(catalog_digest_byte),
        heads,
    )
}

#[allow(clippy::trivially_copy_pass_by_ref)] // Reference shape matches the other crypto test helpers.
fn trusted_anchor_bytes(crypto: &RustCryptoPrimitives, metadata: &Value) -> Vec<u8> {
    let root = Zeroizing::new([0x27; KEY_BYTES]);
    build_revision_anchor(
        crypto,
        &root,
        metadata
            .get("databaseId")
            .and_then(Value::as_str)
            .expect("database id"),
        metadata
            .get("databaseRevision")
            .and_then(Value::as_u64)
            .expect("database revision"),
        metadata
            .get("catalogMetadataDigest")
            .and_then(Value::as_str)
            .expect("catalog digest"),
        metadata
            .get("vaultHeads")
            .and_then(Value::as_object)
            .expect("vault heads"),
    )
    .expect("build anchor")
    .into_bytes()
}

fn tamper_anchor_tag(anchor_bytes: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(anchor_bytes).expect("anchor is UTF-8");
    let marker = "\"authenticationTag\":\"";
    let start = text.find(marker).expect("anchor tag field") + marker.len();
    let end = text[start..]
        .find('"')
        .map(|offset| start + offset)
        .expect("anchor tag terminator");
    format!("{}{}{}", &text[..start], digest(0x99), &text[end..]).into_bytes()
}

#[test]
fn armor_grammar_is_strict_and_bounded() {
    let valid = synthetic_owner_armor();
    let parsed = parse_key_file(&valid).expect("synthetic owner armor parses");
    assert_eq!(parsed.format_version, OWNER_FORMAT_VERSION);
    assert_eq!(parsed.database_id, DATABASE_ID);
    assert_eq!(parsed.key_slot_id, KEY_SLOT_ID);
    assert_eq!(parsed.ciphertext.len(), KEY_BYTES);
    assert_eq!(parsed.tag.len(), AEAD_TAG_BYTES);

    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("truncated", valid[..valid.len() / 2].to_vec()),
        ("missing-final-lf", {
            let mut bytes = valid.clone();
            bytes.pop();
            bytes
        }),
        ("extra-line", {
            let mut bytes = valid.clone();
            bytes.extend_from_slice(b"extra\n");
            bytes
        }),
        (
            "crlf",
            valid
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|index| {
                    let mut bytes = valid.clone();
                    bytes[index] = b'\r';
                    bytes.insert(index + 1, b'\n');
                    bytes
                })
                .expect("armor contains LF"),
        ),
        ("non-ascii", {
            let mut bytes = valid.clone();
            let index = bytes.len() - 20;
            bytes[index] = 0x80;
            bytes
        }),
        (
            "oversized",
            vec![b'A'; usize::try_from(KEYFILE_MAX_BYTES).expect("bound fits") + 1],
        ),
        ("wrong-begin", {
            let mut lines = armor_lines(&valid);
            lines[0] = "-----BEGIN OTHER KEY-----".to_string();
            armor_from_lines(&lines)
        }),
        ("wrong-end", {
            let mut lines = armor_lines(&valid);
            lines[9] = "-----END OTHER KEY-----".to_string();
            armor_from_lines(&lines)
        }),
        (
            "unsupported-version",
            replace_header(&valid, "Version", "3"),
        ),
        (
            "wrong-protection",
            replace_header(&valid, "Protection", "plaintext"),
        ),
        (
            "unsafe-database-id",
            replace_header(&valid, "Database-ID", "db bad"),
        ),
        ("empty-key-slot", replace_header(&valid, "Key-ID", "")),
    ];
    cases.push((
        "short-v1-ciphertext",
        armor_bytes(
            OWNER_FORMAT_VERSION,
            DATABASE_ID,
            KEY_SLOT_ID,
            &fixed_derivation().encode(),
            &[0x11; AEAD_NONCE_BYTES],
            &[0x42; KEY_BYTES - 1],
            &[0x24; AEAD_TAG_BYTES],
        ),
    ));

    for (name, bytes) in cases {
        assert_eq!(
            parse_key_file(&bytes).err(),
            Some(KeyFileError::Malformed),
            "case {name}"
        );
    }
}

#[test]
fn noncanonical_derivation_and_base64_fail_closed() {
    let valid = synthetic_owner_armor();
    let derivation = fixed_derivation();
    let canonical_text = canonical_json(&derivation.to_json()).expect("canonical derivation JSON");
    let spaced_text = canonical_text.replacen('{', "{ ", 1);
    let noncanonical_derivation = encode_base64url(spaced_text.as_bytes());
    assert_ne!(noncanonical_derivation, derivation.encode());

    let mut cases = vec![
        (
            "derivation-padding",
            replace_header(&valid, "Derivation", &format!("{}=", derivation.encode())),
        ),
        (
            "derivation-noncanonical-json",
            replace_header(&valid, "Derivation", &noncanonical_derivation),
        ),
        (
            "derivation-noncanonical-bits",
            replace_header(&valid, "Derivation", "QB"),
        ),
        (
            "nonce-padding",
            replace_header(
                &valid,
                "Nonce",
                &format!("{}=", header_value(&valid, "Nonce")),
            ),
        ),
        (
            "ciphertext-padding",
            replace_header(
                &valid,
                "Ciphertext",
                &format!("{}=", header_value(&valid, "Ciphertext")),
            ),
        ),
        (
            "tag-padding",
            replace_header(&valid, "Tag", &format!("{}=", header_value(&valid, "Tag"))),
        ),
        (
            "nonce-alphabet",
            replace_header(&valid, "Nonce", "+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ),
        (
            "ciphertext-truncated",
            replace_header(
                &valid,
                "Ciphertext",
                &header_value(&valid, "Ciphertext")[..42],
            ),
        ),
        (
            "tag-truncated",
            replace_header(&valid, "Tag", &header_value(&valid, "Tag")[..21]),
        ),
    ];
    cases.push(("ciphertext-extra-byte", {
        let mut decoded = decode_base64url_exact(&header_value(&valid, "Ciphertext"), KEY_BYTES)
            .expect("ciphertext decodes");
        decoded.push(0);
        replace_header(&valid, "Ciphertext", &encode_base64url(&decoded))
    }));

    for (name, bytes) in cases {
        assert_eq!(
            parse_key_file(&bytes).err(),
            Some(KeyFileError::Malformed),
            "case {name}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn owner_keyfile_authenticates_binding_and_rejects_tampering() {
    let crypto = RustCryptoPrimitives::new();
    let key_bytes =
        serialize_key_file(&crypto, &PORTABLE_KEY, DATABASE_ID, KEY_SLOT_ID, PASSPHRASE)
            .expect("serialize owner key file");
    let opened = open_key_file_rich(&crypto, &key_bytes, PASSPHRASE)
        .expect("correct passphrase opens owner key file");
    assert_eq!(opened.database_id, DATABASE_ID);
    assert_eq!(opened.key_slot_id, KEY_SLOT_ID);
    assert_eq!(opened.format_version, OWNER_FORMAT_VERSION);
    assert!(matches!(opened.payload_kind, KeyFilePayloadKind::Owner));
    assert_eq!(opened.portable_key.expose_secret(), PORTABLE_KEY);

    assert_eq!(
        open_key_file_rich(&crypto, &key_bytes, b"wrong-passphrase")
            .expect_err("wrong passphrase must fail"),
        KeyFileError::Authentication
    );
    assert_eq!(
        open_key_file_rich(&crypto, &key_bytes, &vec![b'x'; 1_048_577])
            .expect_err("oversized passphrase must fail before parsing"),
        KeyFileError::Authentication
    );

    let authenticated_failures = vec![
        (
            "nonce",
            flip_encoded_header(&key_bytes, "Nonce", AEAD_NONCE_BYTES),
        ),
        (
            "ciphertext",
            flip_encoded_header(&key_bytes, "Ciphertext", KEY_BYTES),
        ),
        (
            "tag",
            flip_encoded_header(&key_bytes, "Tag", AEAD_TAG_BYTES),
        ),
        (
            "database-binding",
            replace_header(&key_bytes, "Database-ID", OTHER_DATABASE_ID),
        ),
        (
            "key-slot-binding",
            replace_header(&key_bytes, "Key-ID", OTHER_KEY_SLOT_ID),
        ),
    ];
    for (name, bytes) in authenticated_failures {
        assert_eq!(
            open_key_file_rich(&crypto, &bytes, PASSPHRASE)
                .expect_err("authenticated binding must fail"),
            KeyFileError::Authentication,
            "case {name}"
        );
    }

    let swapped_binding = {
        let mut lines = armor_lines(&key_bytes);
        lines.swap(2, 3);
        armor_from_lines(&lines)
    };
    assert_eq!(
        open_key_file_rich(&crypto, &swapped_binding, PASSPHRASE)
            .expect_err("fixed armor line order must fail"),
        KeyFileError::Malformed,
        "swapped fixed-order binding headers are malformed before authentication"
    );

    for (name, bytes) in [
        ("version-2", replace_header(&key_bytes, "Version", "2")),
        ("version-3", replace_header(&key_bytes, "Version", "3")),
        (
            "derivation-reordered",
            replace_header(&key_bytes, "Derivation", "not-base64url!!!"),
        ),
    ] {
        assert_eq!(
            open_key_file_rich(&crypto, &bytes, PASSPHRASE).expect_err("malformed armor must fail"),
            KeyFileError::Malformed,
            "case {name}"
        );
    }
}

#[test]
fn malicious_kdf_parameters_fail_before_argon2() {
    let guard = Argon2GuardCrypto::new();
    let cases = [
        (65_535, 3, 4),
        (262_145, 3, 4),
        (65_536, 2, 4),
        (65_536, 11, 4),
        (65_536, 3, 3),
        (65_536, 3, 17),
    ];
    for (memory_kib, passes, parallelism) in cases {
        let derivation = PassphraseDerivation {
            salt: [0x5a; 16],
            memory_kib,
            passes,
            parallelism,
        };
        let bytes = armor_bytes(
            OWNER_FORMAT_VERSION,
            DATABASE_ID,
            KEY_SLOT_ID,
            &derivation.encode(),
            &[0x11; AEAD_NONCE_BYTES],
            &[0x42; KEY_BYTES],
            &[0x24; AEAD_TAG_BYTES],
        );
        assert_eq!(
            open_key_file_rich(&guard, &bytes, PASSPHRASE)
                .expect_err("out-of-range KDF parameters must fail"),
            KeyFileError::Malformed,
            "parameters memory={memory_kib} passes={passes} parallelism={parallelism}"
        );
    }
    assert_eq!(
        guard.calls(),
        0,
        "Argon2 must not run for rejected parameters"
    );
}

#[test]
fn local_share_v2_roundtrips_and_rejects_cross_database_bootstrap() {
    let crypto = RustCryptoPrimitives::new();
    let anchor = valid_bootstrap_anchor(DATABASE_ID);
    let bootstrap_file = serialize_local_share_key_file(
        &crypto,
        &PORTABLE_KEY,
        DATABASE_ID,
        KEY_SLOT_ID,
        PASSPHRASE,
        Some(&anchor),
    )
    .expect("serialize bootstrap share key");
    let parsed = parse_key_file(&bootstrap_file).expect("share armor parses");
    assert_eq!(parsed.format_version, LOCAL_SHARE_FORMAT_VERSION);
    let opened = open_key_file_rich(&crypto, &bootstrap_file, PASSPHRASE).expect("share key opens");
    assert!(matches!(
        &opened.payload_kind,
        KeyFilePayloadKind::LocalShare {
            bootstrap: Some(value)
        } if value == &anchor
    ));
    assert_eq!(
        open_key_file_rich(&crypto, &bootstrap_file, b"wrong-share-passphrase")
            .expect_err("wrong share passphrase must fail"),
        KeyFileError::Authentication
    );

    let consumed_file = serialize_local_share_key_file(
        &crypto,
        &PORTABLE_KEY,
        DATABASE_ID,
        KEY_SLOT_ID,
        PASSPHRASE,
        None,
    )
    .expect("serialize consumed share key");
    let opened =
        open_key_file_rich(&crypto, &consumed_file, PASSPHRASE).expect("consumed share key opens");
    assert!(matches!(
        opened.payload_kind,
        KeyFilePayloadKind::LocalShare { bootstrap: None }
    ));

    let foreign_anchor = valid_bootstrap_anchor(OTHER_DATABASE_ID);
    assert_eq!(
        serialize_local_share_key_file(
            &crypto,
            &PORTABLE_KEY,
            DATABASE_ID,
            KEY_SLOT_ID,
            PASSPHRASE,
            Some(&foreign_anchor),
        )
        .expect_err("cross-database bootstrap must not serialize"),
        KeyFileError::Malformed
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn local_share_v2_malformed_payloads_fail_after_authenticated_decryption() {
    let codec = CodecTestCrypto::new();
    let minimum_v2_ciphertext = armor_bytes(
        LOCAL_SHARE_FORMAT_VERSION,
        DATABASE_ID,
        KEY_SLOT_ID,
        &fixed_derivation().encode(),
        &[0x11; AEAD_NONCE_BYTES],
        &[0x42; 37],
        &[0x24; AEAD_TAG_BYTES],
    );
    let parsed = parse_key_file(&minimum_v2_ciphertext).expect("v2 minimum ciphertext parses");
    assert_eq!(parsed.ciphertext.len(), 37);

    let valid_anchor = valid_bootstrap_anchor(DATABASE_ID);
    let valid_anchor_json = canonical_json(&valid_anchor).expect("anchor JSON");
    let noncanonical_anchor_json = valid_anchor_json.replacen(',', ", ", 1);
    assert_ne!(noncanonical_anchor_json, valid_anchor_json);

    let mut missing_heads = valid_anchor.clone();
    missing_heads
        .as_object_mut()
        .expect("anchor object")
        .remove("vaultHeads");
    let missing_heads_json = canonical_json(&missing_heads).expect("missing-heads JSON");
    let foreign_anchor_json =
        canonical_json(&valid_bootstrap_anchor(OTHER_DATABASE_ID)).expect("foreign anchor JSON");

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("ciphertext-below-v2-minimum", {
            let derivation = fixed_derivation();
            armor_bytes(
                LOCAL_SHARE_FORMAT_VERSION,
                DATABASE_ID,
                KEY_SLOT_ID,
                &derivation.encode(),
                &[0x11; AEAD_NONCE_BYTES],
                &[0x42; 36],
                &[0x24; AEAD_TAG_BYTES],
            )
        }),
        ("invalid-bootstrap-flag", {
            let payload = share_payload_with_anchor_bytes(2, 0, &[]);
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("bootstrap-without-anchor-bytes", {
            let payload = share_payload_with_anchor_bytes(1, 0, &[]);
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("consumed-bootstrap-with-trailing-anchor", {
            let payload = share_payload_with_anchor_bytes(0, 1, b"x");
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("declared-anchor-length-mismatch", {
            let payload = share_payload_with_anchor_bytes(1, 10, valid_anchor_json.as_bytes());
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("declared-anchor-length-overflow", {
            let payload =
                share_payload_with_anchor_bytes(1, u32::MAX, valid_anchor_json.as_bytes());
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("noncanonical-anchor-json", {
            let payload = share_payload_with_anchor_bytes(
                1,
                u32::try_from(noncanonical_anchor_json.len()).expect("length fits"),
                noncanonical_anchor_json.as_bytes(),
            );
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("anchor-schema-missing-vault-heads", {
            let payload = share_payload_with_anchor_bytes(
                1,
                u32::try_from(missing_heads_json.len()).expect("length fits"),
                missing_heads_json.as_bytes(),
            );
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("cross-database-anchor-payload", {
            let payload = share_payload_with_anchor_bytes(
                1,
                u32::try_from(foreign_anchor_json.len()).expect("length fits"),
                foreign_anchor_json.as_bytes(),
            );
            seal_share_payload_for_test(&codec, DATABASE_ID, &payload)
        }),
        ("armor-database-does-not-match-anchor", {
            let payload = share_payload_with_anchor_bytes(
                1,
                u32::try_from(valid_anchor_json.len()).expect("length fits"),
                valid_anchor_json.as_bytes(),
            );
            seal_share_payload_for_test(&codec, OTHER_DATABASE_ID, &payload)
        }),
    ];

    for (name, bytes) in cases {
        assert_eq!(
            open_key_file_rich(&codec, &bytes, PASSPHRASE)
                .expect_err("malformed share payload must fail"),
            KeyFileError::Malformed,
            "case {name}"
        );
    }

    // A correctly framed but wrongly encrypted payload still fails as
    // authentication, not as a payload-schema error.
    let valid_share = seal_share_payload_for_test(&codec, DATABASE_ID, &share_payload(None));
    let tampered = flip_encoded_header(&valid_share, "Tag", AEAD_TAG_BYTES);
    assert_eq!(
        open_key_file_rich(&codec, &tampered, PASSPHRASE).expect_err("tag mismatch must fail"),
        KeyFileError::Authentication
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn revision_anchor_rejects_rollback_fork_and_non_exact_vault_sets() {
    let crypto = RustCryptoPrimitives::new();
    let root = Zeroizing::new([0x27; KEY_BYTES]);
    let trusted_heads = anchor_heads(&[("vault_a", 5, 0xb1), ("vault_b", 3, 0xc1)]);
    let trusted = anchor_metadata(DATABASE_ID, 2, 0xa1, &trusted_heads);
    let anchor_bytes = trusted_anchor_bytes(&crypto, &trusted);

    let cases: Vec<(&str, Value, bool, Result<(), DatabaseCryptoError>)> = vec![
        (
            "equal-state",
            anchor_metadata(DATABASE_ID, 2, 0xa1, &trusted_heads),
            true,
            Ok(()),
        ),
        (
            "database-rollback",
            anchor_metadata(DATABASE_ID, 1, 0xa1, &trusted_heads),
            false,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "same-revision-catalog-fork",
            anchor_metadata(DATABASE_ID, 2, 0xa2, &trusted_heads),
            false,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "cross-database",
            anchor_metadata(OTHER_DATABASE_ID, 3, 0xa1, &trusted_heads),
            false,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "vault-revision-regression",
            {
                let heads = anchor_heads(&[("vault_a", 4, 0xb1), ("vault_b", 3, 0xc1)]);
                anchor_metadata(DATABASE_ID, 3, 0xa1, &heads)
            },
            false,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "vault-digest-fork",
            {
                let heads = anchor_heads(&[("vault_a", 5, 0xb9), ("vault_b", 3, 0xc1)]);
                anchor_metadata(DATABASE_ID, 3, 0xa1, &heads)
            },
            false,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "same-revision-vault-removal",
            {
                let heads = anchor_heads(&[("vault_b", 3, 0xc1)]);
                anchor_metadata(DATABASE_ID, 2, 0xa1, &heads)
            },
            false,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "newer-database-vault-removal-nonexact",
            {
                let heads = anchor_heads(&[("vault_b", 3, 0xc1)]);
                anchor_metadata(DATABASE_ID, 3, 0xa1, &heads)
            },
            false,
            Ok(()),
        ),
        (
            "newer-database-vault-removal-exact",
            {
                let heads = anchor_heads(&[("vault_b", 3, 0xc1)]);
                anchor_metadata(DATABASE_ID, 3, 0xa1, &heads)
            },
            true,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "newer-database-vault-addition-nonexact",
            {
                let heads = anchor_heads(&[
                    ("vault_a", 5, 0xb1),
                    ("vault_b", 3, 0xc1),
                    ("vault_c", 1, 0xd1),
                ]);
                anchor_metadata(DATABASE_ID, 3, 0xa1, &heads)
            },
            false,
            Ok(()),
        ),
        (
            "newer-database-vault-addition-exact",
            {
                let heads = anchor_heads(&[
                    ("vault_a", 5, 0xb1),
                    ("vault_b", 3, 0xc1),
                    ("vault_c", 1, 0xd1),
                ]);
                anchor_metadata(DATABASE_ID, 3, 0xa1, &heads)
            },
            true,
            Err(DatabaseCryptoError::Authentication),
        ),
        (
            "unsafe-observed-revision",
            anchor_metadata(
                DATABASE_ID,
                MAX_LEGACY_SAFE_REVISION + 1,
                0xa1,
                &trusted_heads,
            ),
            false,
            Err(DatabaseCryptoError::Malformed),
        ),
    ];

    for (name, observed, exact, expected) in cases {
        assert_eq!(
            verify_anchor_file_against_observed(&crypto, &root, &anchor_bytes, &observed, exact,)
                .map(|_| ()),
            expected,
            "case {name}"
        );
    }

    let tampered_anchor = tamper_anchor_tag(&anchor_bytes);
    assert_eq!(
        verify_anchor_file_against_observed(
            &crypto,
            &root,
            &tampered_anchor,
            &anchor_metadata(DATABASE_ID, 2, 0xa1, &trusted_heads),
            true,
        )
        .map(|_| ()),
        Err(DatabaseCryptoError::Authentication),
        "anchor authentication tag tampering must fail"
    );

    let wrong_root = Zeroizing::new([0x99; KEY_BYTES]);
    assert_eq!(
        verify_anchor_file_against_observed(
            &crypto,
            &wrong_root,
            &anchor_bytes,
            &anchor_metadata(DATABASE_ID, 2, 0xa1, &trusted_heads),
            true,
        )
        .map(|_| ()),
        Err(DatabaseCryptoError::Authentication),
        "anchor must be bound to the database root key"
    );
}
