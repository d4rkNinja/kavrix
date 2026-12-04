//! Datastore profile registry model (version 2) with sensitive-key
//! rejection. Never stores MongoDB URIs, passphrases, tokens, or key
//! material. Canonical-JSON persistence through the protected filesystem.

use serde_json::{Map, Value, json};

use crate::shared::serialization::canonical_json;

pub const PROFILE_REGISTRY_VERSION: u32 = 2;
pub const PROFILE_REGISTRY_MAX_BYTES: u64 = 256 * 1024;
pub const PROFILE_REGISTRY_MAX_PROFILES: usize = 256;

/// Substrings that mark a configuration key as sensitive; any occurrence in
/// any key (case-insensitive) rejects the whole document.
const SENSITIVE_KEY_MARKERS: [&str; 6] = [
    "uri",
    "password",
    "passphrase",
    "token",
    "secret",
    "credential",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileStorage {
    File {
        data_file: String,
    },
    MongoDb {
        database: String,
        database_collection: String,
        vault_collection: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileEntry {
    pub id: String,
    pub key_file: String,
    pub storage: ProfileStorage,
    pub database_id: Option<String>,
    pub default_vault_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProfileRegistry {
    pub current: Option<String>,
    pub profiles: Vec<ProfileEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProfileRegistryError {
    #[error("profile registry is malformed")]
    Malformed,
    #[error("profile registry contains sensitive keys")]
    SensitiveKeys,
    #[error("profile id already exists")]
    Duplicate,
    #[error("profile does not exist")]
    Missing,
}

fn contains_sensitive_key(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(key, child)| {
            let lower = key.to_ascii_lowercase();
            SENSITIVE_KEY_MARKERS
                .iter()
                .any(|marker| lower.contains(marker))
                || contains_sensitive_key(child)
        }),
        Value::Array(items) => items.iter().any(contains_sensitive_key),
        _ => false,
    }
}

pub fn registry_to_json(registry: &ProfileRegistry) -> Value {
    let mut profiles: Vec<ProfileEntry> = registry.profiles.clone();
    profiles.sort_by(|a, b| a.id.cmp(&b.id));
    let entries: Vec<Value> = profiles
        .iter()
        .map(|profile| {
            let mut object = Map::new();
            object.insert("id".into(), json!(profile.id));
            object.insert("keyFile".into(), json!(profile.key_file));
            match &profile.storage {
                ProfileStorage::File { data_file } => {
                    object.insert("datastore".into(), json!("file"));
                    object.insert("dataFile".into(), json!(data_file));
                }
                ProfileStorage::MongoDb {
                    database,
                    database_collection,
                    vault_collection,
                } => {
                    object.insert("datastore".into(), json!("mongodb"));
                    object.insert("database".into(), json!(database));
                    object.insert("databaseCollection".into(), json!(database_collection));
                    object.insert("vaultCollection".into(), json!(vault_collection));
                }
            }
            if let Some(database_id) = &profile.database_id {
                object.insert("databaseId".into(), json!(database_id));
            }
            if let Some(vault) = &profile.default_vault_id {
                object.insert("defaultVaultId".into(), json!(vault));
            }
            Value::Object(object)
        })
        .collect();
    json!({
        "version": PROFILE_REGISTRY_VERSION,
        "current": registry.current,
        "profiles": entries,
    })
}

pub fn registry_to_bytes(registry: &ProfileRegistry) -> Vec<u8> {
    let mut out = canonical_json(&registry_to_json(registry)).unwrap_or_default();
    out.push('\n');
    out.into_bytes()
}

#[allow(clippy::too_many_lines)]
pub fn registry_from_bytes(bytes: &[u8]) -> Result<ProfileRegistry, ProfileRegistryError> {
    if bytes.len() as u64 > PROFILE_REGISTRY_MAX_BYTES {
        return Err(ProfileRegistryError::Malformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ProfileRegistryError::Malformed)?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let value: Value =
        serde_json::from_str(trimmed).map_err(|_| ProfileRegistryError::Malformed)?;
    if contains_sensitive_key(&value) {
        return Err(ProfileRegistryError::SensitiveKeys);
    }
    let object = value.as_object().ok_or(ProfileRegistryError::Malformed)?;
    let allowed = ["version", "current", "profiles"];
    if object.len() != allowed.len() || object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ProfileRegistryError::Malformed);
    }
    if object.get("version").and_then(Value::as_u64) != Some(u64::from(PROFILE_REGISTRY_VERSION)) {
        return Err(ProfileRegistryError::Malformed);
    }
    let current = match object.get("current") {
        Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or(ProfileRegistryError::Malformed)?
                .to_string(),
        ),
        None => return Err(ProfileRegistryError::Malformed),
    };
    let entries = object
        .get("profiles")
        .and_then(Value::as_array)
        .ok_or(ProfileRegistryError::Malformed)?;
    if entries.len() > PROFILE_REGISTRY_MAX_PROFILES {
        return Err(ProfileRegistryError::Malformed);
    }
    let mut profiles = Vec::new();
    for entry in entries {
        let object = entry.as_object().ok_or(ProfileRegistryError::Malformed)?;
        let id = object
            .get("id")
            .and_then(Value::as_str)
            .ok_or(ProfileRegistryError::Malformed)?
            .to_string();
        let key_file = object
            .get("keyFile")
            .and_then(Value::as_str)
            .ok_or(ProfileRegistryError::Malformed)?
            .to_string();
        let datastore = object
            .get("datastore")
            .and_then(Value::as_str)
            .ok_or(ProfileRegistryError::Malformed)?;
        let storage = match datastore {
            "file" => ProfileStorage::File {
                data_file: object
                    .get("dataFile")
                    .and_then(Value::as_str)
                    .ok_or(ProfileRegistryError::Malformed)?
                    .to_string(),
            },
            "mongodb" => ProfileStorage::MongoDb {
                database: object
                    .get("database")
                    .and_then(Value::as_str)
                    .ok_or(ProfileRegistryError::Malformed)?
                    .to_string(),
                database_collection: object
                    .get("databaseCollection")
                    .and_then(Value::as_str)
                    .ok_or(ProfileRegistryError::Malformed)?
                    .to_string(),
                vault_collection: object
                    .get("vaultCollection")
                    .and_then(Value::as_str)
                    .ok_or(ProfileRegistryError::Malformed)?
                    .to_string(),
            },
            _ => return Err(ProfileRegistryError::Malformed),
        };
        let database_id = object
            .get("databaseId")
            .and_then(Value::as_str)
            .map(str::to_string);
        let default_vault_id = object
            .get("defaultVaultId")
            .and_then(Value::as_str)
            .map(str::to_string);
        if profiles.iter().any(|p: &ProfileEntry| p.id == id) {
            return Err(ProfileRegistryError::Duplicate);
        }
        profiles.push(ProfileEntry {
            id,
            key_file,
            storage,
            database_id,
            default_vault_id,
        });
    }
    if let Some(selected) = &current
        && !profiles.iter().any(|p| p.id == *selected)
    {
        return Err(ProfileRegistryError::Missing);
    }
    Ok(ProfileRegistry { current, profiles })
}
