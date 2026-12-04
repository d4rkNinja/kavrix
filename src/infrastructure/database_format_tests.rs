//! Database format tests using production infrastructure cryptography.
//!
//! These tests intentionally live in `infrastructure` so feature modules never
//! depend outward on concrete cryptographic adapters, even in test builds.

#[cfg(test)]
mod database_crypto_format_tests {

    use crate::infrastructure::crypto::RustCryptoPrimitives;
    use crate::modules::database::crypto::*;
    use serde_json::json;

    #[test]
    fn aad_binary_roundtrip_shape() {
        let aad = DatabaseAad {
            version: 1,
            database_id: "db_test".into(),
            vault_id: Some("vault_x".into()),
            entity_type: "database-catalog".into(),
            entity_id: "db_test".into(),
            purpose: "catalog".into(),
            schema_version: 1,
            key_version: 1,
            revision: 0,
            metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        let encoded = aad.encode();
        // domain length prefix first
        assert_eq!(
            &encoded[0..4],
            &u32::try_from(DB_AAD_DOMAIN.len())
                .expect("test domain length fits in u32")
                .to_be_bytes()
        );
        assert!(encoded.len() > DB_AAD_DOMAIN.len() + 40);
    }

    #[test]
    fn aad_json_strict_rejects_extra_members() {
        let aad = DatabaseAad {
            version: 1,
            database_id: "db_test".into(),
            vault_id: None,
            entity_type: "database-catalog".into(),
            entity_id: "db_test".into(),
            purpose: "catalog".into(),
            schema_version: 1,
            key_version: 1,
            revision: 0,
            metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        let mut json = aad.to_json();
        assert!(DatabaseAad::from_json(&json).is_some());
        json.as_object_mut()
            .unwrap()
            .insert("evil".into(), json!(1));
        assert!(DatabaseAad::from_json(&json).is_none());
    }

    #[test]
    fn envelope_roundtrip_and_tamper() {
        let crypto = RustCryptoPrimitives::new();
        let key = [9u8; 32];
        let aad = DatabaseAad {
            version: 1,
            database_id: "db_test".into(),
            vault_id: None,
            entity_type: "database-catalog".into(),
            entity_id: "db_test".into(),
            purpose: "catalog".into(),
            schema_version: 1,
            key_version: 1,
            revision: 0,
            metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        let envelope = seal_envelope(&crypto, &key, aad, b"plaintext-content").expect("seal");
        let json = envelope_to_json(&envelope);
        let parsed = envelope_from_json(&json).expect("parse");
        assert_eq!(parsed, envelope);
        let opened = open_envelope(&crypto, &key, &parsed).expect("open");
        assert_eq!(opened.expose_secret(), b"plaintext-content");
        let mut tampered = parsed.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(open_envelope(&crypto, &key, &tampered).is_err());
    }

    #[test]
    fn digest_is_domain_separated() {
        let crypto = RustCryptoPrimitives::new();
        let key = [1u8; 32];
        let metadata = json!({"databaseId":"db_x","revision":0});
        let first =
            metadata_digest(&crypto, &key, CATALOG_DIGEST_DOMAIN, &metadata, b"pt").unwrap();
        let second =
            metadata_digest(&crypto, &key, VAULT_PAYLOAD_DIGEST_DOMAIN, &metadata, b"pt").unwrap();
        assert_ne!(first, second);
        assert_eq!(first.len(), 43);
    }

    #[test]
    fn aad_json_rejects_legacy_schema_violations() {
        let valid = DatabaseAad {
            version: 1,
            database_id: "db_test".into(),
            vault_id: None,
            entity_type: "database-catalog".into(),
            entity_id: "db_test".into(),
            purpose: "catalog".into(),
            schema_version: 1,
            key_version: 1,
            revision: 0,
            metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        for mutate in [
            (|aad: &mut DatabaseAad| aad.database_id = "db space".into()) as fn(&mut DatabaseAad),
            (|aad: &mut DatabaseAad| aad.revision = 9_007_199_254_740_992),
            (|aad: &mut DatabaseAad| aad.schema_version = 2),
            (|aad: &mut DatabaseAad| aad.key_version = 0),
        ] {
            let mut invalid = valid.clone();
            mutate(&mut invalid);
            assert!(DatabaseAad::from_json(&invalid.to_json()).is_none());
        }
    }

    #[test]
    fn seal_envelope_rejects_empty_plaintext() {
        let crypto = RustCryptoPrimitives::new();
        let aad = DatabaseAad {
            version: 1,
            database_id: "db_test".into(),
            vault_id: None,
            entity_type: "database-catalog".into(),
            entity_id: "db_test".into(),
            purpose: "catalog".into(),
            schema_version: 1,
            key_version: 1,
            revision: 0,
            metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        assert!(seal_envelope(&crypto, &[9u8; 32], aad, b"").is_err());
    }
}

#[cfg(test)]
mod database_document_format_tests {

    use crate::infrastructure::crypto::RustCryptoPrimitives;
    use crate::modules::database::crypto::{
        DatabaseAad, DatabaseEnvelope, ROOT_WRAP_CONTEXT, seal_envelope,
    };
    use crate::modules::database::documents::*;
    use serde_json::{Map, Value, json};

    fn sample_envelope() -> DatabaseEnvelope {
        let crypto = RustCryptoPrimitives::new();
        let aad = DatabaseAad {
            version: 1,
            database_id: "db_x".into(),
            vault_id: None,
            entity_type: "wrapped-database-root".into(),
            entity_id: "slot_x".into(),
            purpose: "database-root".into(),
            schema_version: 1,
            key_version: 1,
            revision: 0,
            metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        seal_envelope(
            &crypto,
            &[7u8; 32],
            aad,
            b"01234567890123456789012345678901",
        )
        .unwrap()
    }

    fn sample_catalog_envelope() -> DatabaseEnvelope {
        let crypto = RustCryptoPrimitives::new();
        let aad = DatabaseAad {
            version: 1,
            database_id: "db_x".into(),
            vault_id: None,
            entity_type: "database-catalog".into(),
            entity_id: "db_x".into(),
            purpose: "catalog".into(),
            schema_version: 1,
            key_version: 1,
            revision: 0,
            metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        seal_envelope(&crypto, &[7u8; 32], aad, b"catalog-plaintext").unwrap()
    }

    fn sample_slot() -> KeySlot {
        KeySlot {
            slot_version: 1,
            id: "slot_x".into(),
            slot_type: "portable-key".into(),
            state: "active".into(),
            key_version: 1,
            derivation: SlotDerivation {
                salt: vec![1u8; 32],
                context: ROOT_WRAP_CONTEXT.into(),
            },
            wrapped_database_root: sample_envelope(),
            created_at: "2024-01-01T00:00:00.000Z".into(),
            revoked_at: None,
        }
    }

    fn sample_database() -> DatabaseDocument {
        DatabaseDocument {
            id: "db_x".into(),
            schema_version: 1,
            cryptographic_version: 1,
            current_key_version: 1,
            key_slot: sample_slot(),
            recovery_slots: vec![],
            revision: 0,
            encrypted_catalog: sample_catalog_envelope(),
            catalog_metadata_digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            created_at: "2024-01-01T00:00:00.000Z".into(),
            updated_at: "2024-01-01T00:00:00.000Z".into(),
        }
    }

    #[test]
    fn container_roundtrip_is_byte_stable() {
        let container = FileContainer {
            database: sample_database(),
            vaults: vec![],
        };
        let bytes = container_to_bytes(&container);
        assert!(bytes.ends_with('\n'));
        let parsed = container_from_bytes(bytes.as_bytes()).expect("parse");
        assert_eq!(parsed, container);
        // Re-serialization is byte-identical (canonical form).
        assert_eq!(container_to_bytes(&parsed), bytes);
    }

    #[test]
    fn container_rejects_extra_keys_and_bad_format() {
        let container = FileContainer {
            database: sample_database(),
            vaults: vec![],
        };
        let bytes = container_to_bytes(&container);
        let mut value: Value = serde_json::from_str(bytes.trim_end()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(1));
        assert!(container_from_bytes(serde_json::to_string(&value).unwrap().as_bytes()).is_none());
    }

    #[test]
    fn key_slot_rejects_wrong_context() {
        let json = key_slot_to_json(&sample_slot());
        assert!(key_slot_from_json(&json, ROOT_WRAP_CONTEXT).is_some());
        assert!(key_slot_from_json(&json, "wrong-context").is_none());
    }

    #[test]
    fn key_slot_enforces_legacy_revocation_vocabulary() {
        let mut slot = sample_slot();
        slot.slot_type = "recovery-key".into();
        slot.derivation.context = crate::modules::database::crypto::RECOVERY_WRAP_CONTEXT.into();
        slot.state = "revoked".into();
        slot.revoked_at = Some("2024-01-02T00:00:00.000Z".into());
        let json = key_slot_to_json(&slot);
        assert!(
            key_slot_from_json(
                &json,
                crate::modules::database::crypto::RECOVERY_WRAP_CONTEXT,
            )
            .is_some()
        );

        let mut retired = serde_json::to_string(&json).unwrap();
        retired = retired.replace("\"revoked\"", "\"retired\"");
        let retired: Value = serde_json::from_str(&retired).unwrap();
        assert!(
            key_slot_from_json(
                &retired,
                crate::modules::database::crypto::RECOVERY_WRAP_CONTEXT,
            )
            .is_none()
        );

        let mut missing_timestamp = slot.clone();
        missing_timestamp.revoked_at = None;
        assert!(
            key_slot_from_json(
                &key_slot_to_json(&missing_timestamp),
                crate::modules::database::crypto::RECOVERY_WRAP_CONTEXT,
            )
            .is_none()
        );
    }

    #[test]
    fn database_document_rejects_catalog_transplant() {
        let mut database = sample_database();
        database.encrypted_catalog = sample_envelope();
        assert!(database_document_from_json(&database_document_to_json(&database)).is_none());
    }

    #[test]
    fn anchor_document_roundtrip() {
        let metadata = revision_anchor_metadata("db_x", 3, "digest", &Map::new());
        let document = revision_anchor_document(&metadata, "tag-value");
        let (parsed_metadata, tag) = revision_anchor_parse(document.as_bytes()).expect("parse");
        assert_eq!(parsed_metadata, metadata);
        assert_eq!(tag, "tag-value");
    }

    #[test]
    fn legacy_revision_anchor_known_answer_verifies_and_tampering_fails() {
        // Independently calculated legacy vector: HKDF-SHA256 with a 32-byte
        // zero salt and info `kavrix/database-revision-anchor/v1`, then
        // HMAC-SHA256 over canonical JSON containing domain, format, version,
        // and the complete anchor metadata.
        let crypto = RustCryptoPrimitives::new();
        let root: [u8; 32] =
            core::array::from_fn(|index| u8::try_from(index).expect("32-element index fits u8"));
        let mut heads = Map::new();
        heads.insert(
            "vault_a".into(),
            json!({
                "metadataDigest": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                "revision": 0
            }),
        );
        let metadata = revision_anchor_metadata(
            "db_test",
            2,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &heads,
        );
        let raw = concat!(
            "{\"authenticationTag\":\"btAiv13At17rvfC2ch6CpO7zWrWb4xC6XU6GnwBKf9c\",",
            "\"catalogMetadataDigest\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",",
            "\"databaseId\":\"db_test\",\"databaseRevision\":2,",
            "\"format\":\"kavrix-database-revision-anchor\",",
            "\"vaultHeads\":{\"vault_a\":{\"metadataDigest\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\",\"revision\":0}},",
            "\"version\":1}\n"
        );
        crate::modules::database::factory::verify_revision_anchor(
            &crypto,
            &root,
            raw.as_bytes(),
            &metadata,
        )
        .expect("legacy anchor vector must verify");
        let wrong_root = [9u8; 32];
        assert!(
            crate::modules::database::factory::verify_revision_anchor(
                &crypto,
                &wrong_root,
                raw.as_bytes(),
                &metadata,
            )
            .is_err()
        );
        let tampered = raw.replace(
            "btAiv13At17rvfC2ch6CpO7zWrWb4xC6XU6GnwBKf9c",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        );
        assert!(
            crate::modules::database::factory::verify_revision_anchor(
                &crypto,
                &root,
                tampered.as_bytes(),
                &metadata,
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod protected_file_format_tests {
    use crate::infrastructure::crypto::RustCryptoPrimitives;
    use crate::modules::database::keyfile::{open_key_file, serialize_key_file};
    use crate::modules::recovery::kit::{open_recovery_kit, serialize_recovery_kit};

    #[test]
    fn key_file_open_enforces_legacy_passphrase_byte_length() {
        let crypto = RustCryptoPrimitives::new();
        let bytes = serialize_key_file(
            &crypto,
            &[7u8; 32],
            "db_test",
            "slot_test",
            b"owner-passphrase",
        )
        .expect("serialize");
        assert_eq!(
            open_key_file(&crypto, &bytes, b"short").expect_err("short passphrase must fail"),
            crate::modules::database::keyfile::KeyFileError::Authentication
        );
    }

    #[test]
    fn recovery_kit_open_enforces_legacy_passphrase_byte_length() {
        let crypto = RustCryptoPrimitives::new();
        let bytes = serialize_recovery_kit(
            &crypto,
            &[8u8; 32],
            "db_test",
            "recovery_test",
            b"recovery-passphrase",
        )
        .expect("serialize");
        assert_eq!(
            open_recovery_kit(&crypto, &bytes, b"short").expect_err("short passphrase must fail"),
            crate::modules::recovery::kit::RecoveryKitError::Authentication
        );
    }
}
