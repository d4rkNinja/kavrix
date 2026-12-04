//! Built-in credential template registry.
//!
//! Templates are immutable compiled-in definitions. User-defined reusable
//! template persistence is deliberately not part of this milestone; custom
//! fields are stored inline on the credential item instead.

#![allow(dead_code)] // Shared crate-visible service/API surface is consumed by interface adapters in later composition tasks.
use serde_json::{Value, json};

use crate::modules::credential::domain::{
    CopyPolicy, CredentialError, CredentialFieldType, ExportPolicy, ReauthenticationPolicy,
    RevealPolicy, ValidationConstraints, validate_field_key,
};

/// Static closed validation constraints for one built-in template field.
///
/// This const-friendly representation mirrors `ValidationConstraints` without
/// permitting user-supplied executable validation or arbitrary regex.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TemplateValidationSpec {
    pub min_length: Option<u64>,
    pub max_length: Option<u64>,
    pub pattern: Option<&'static str>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub allowed_schemes: &'static [&'static str],
}

impl TemplateValidationSpec {
    const EMPTY: Self = Self {
        min_length: None,
        max_length: None,
        pattern: None,
        minimum: None,
        maximum: None,
        allowed_schemes: &[],
    };

    /// Owned schema representation returned to dynamic interface forms.
    pub(crate) fn constraints(self) -> ValidationConstraints {
        ValidationConstraints {
            min_length: self.min_length,
            max_length: self.max_length,
            pattern: self.pattern.map(str::to_owned),
            minimum: self.minimum,
            maximum: self.maximum,
            allowed_schemes: self
                .allowed_schemes
                .iter()
                .map(|scheme| (*scheme).to_owned())
                .collect(),
        }
    }

    /// Legacy structured-payload representation persisted in template groups.
    pub(crate) fn legacy_rules(self) -> Option<Value> {
        let mut rules = serde_json::Map::new();
        if let Some(value) = self.min_length {
            rules.insert("minLength".into(), json!(value));
        }
        if let Some(value) = self.max_length {
            rules.insert("maxLength".into(), json!(value));
        }
        if let Some(value) = self.pattern {
            rules.insert("namedValidation".into(), json!(value));
        }
        if let Some(value) = self.minimum {
            rules.insert("min".into(), json!(value));
        }
        if let Some(value) = self.maximum {
            rules.insert("max".into(), json!(value));
        }
        if !self.allowed_schemes.is_empty() {
            rules.insert("allowedSchemes".into(), json!(self.allowed_schemes));
        }
        (!rules.is_empty()).then_some(Value::Object(rules))
    }
}

/// Static template field definition.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // Static template metadata mirrors independent legacy policy bits.
pub(crate) struct TemplateFieldSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub description: Option<&'static str>,
    pub field_type: CredentialFieldType,
    pub required: bool,
    pub sensitive: bool,
    pub repeatable: bool,
    pub copyable: bool,
    pub searchable_locally: bool,
    pub show_in_preview: bool,
    pub copy_policy: CopyPolicy,
    pub reveal_policy: RevealPolicy,
    pub reauthentication_policy: ReauthenticationPolicy,
    pub export_policy: ExportPolicy,
    pub sort_order: u32,
    pub validation: TemplateValidationSpec,
}

const fn field(
    key: &'static str,
    label: &'static str,
    field_type: CredentialFieldType,
    required: bool,
    sensitive: bool,
    sort_order: u32,
) -> TemplateFieldSpec {
    field_with_validation(
        key,
        label,
        field_type,
        required,
        sensitive,
        sort_order,
        TemplateValidationSpec::EMPTY,
    )
}

const PORT_VALIDATION: TemplateValidationSpec = TemplateValidationSpec {
    min_length: None,
    max_length: None,
    pattern: None,
    minimum: Some(1.0),
    maximum: Some(65_535.0),
    allowed_schemes: &[],
};

const fn field_with_validation(
    key: &'static str,
    label: &'static str,
    field_type: CredentialFieldType,
    required: bool,
    sensitive: bool,
    sort_order: u32,
    validation: TemplateValidationSpec,
) -> TemplateFieldSpec {
    TemplateFieldSpec {
        key,
        label,
        description: None,
        field_type,
        required,
        sensitive,
        repeatable: false,
        copyable: true,
        searchable_locally: false,
        show_in_preview: false,
        copy_policy: CopyPolicy::Allowed,
        reveal_policy: if sensitive {
            RevealPolicy::Confirm
        } else {
            RevealPolicy::Never
        },
        reauthentication_policy: ReauthenticationPolicy::AfterLock,
        export_policy: ExportPolicy::Guarded,
        sort_order,
        validation,
    }
}

/// Static built-in template definition.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TemplateSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub category: &'static str,
    pub schema_version: u32,
    pub custom_fields_allowed: bool,
    pub fields: &'static [TemplateFieldSpec],
}

impl TemplateSpec {
    /// Legacy group identifier internally created for this template.
    #[must_use]
    pub(crate) fn legacy_group_id(&self) -> String {
        format!("service.template.{}.v{}", self.id, self.schema_version)
    }

    /// Legacy template identifier stored inside the group and item.
    #[must_use]
    pub(crate) fn legacy_template_id(&self) -> String {
        format!("template.{}", self.id)
    }

    /// Deterministic field id for one stable key.
    #[must_use]
    pub(crate) fn legacy_field_id(&self, key: &str) -> String {
        format!("field.{}.{}", self.id, key)
    }
}

const GENERIC_SECRET_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "value",
        "Secret value",
        CredentialFieldType::Secret,
        true,
        true,
        0,
    ),
    field(
        "notes",
        "Notes",
        CredentialFieldType::MultilineText,
        false,
        false,
        1,
    ),
];
const API_KEY_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "api_key",
        "API key",
        CredentialFieldType::ApiKey,
        true,
        true,
        0,
    ),
    field(
        "key_id",
        "Key identifier",
        CredentialFieldType::Text,
        false,
        false,
        1,
    ),
    field(
        "url",
        "Service URL",
        CredentialFieldType::Url,
        false,
        false,
        2,
    ),
    field(
        "expires_at",
        "Expiration date",
        CredentialFieldType::Date,
        false,
        false,
        3,
    ),
];
const ACCESS_TOKEN_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "token",
        "Access token",
        CredentialFieldType::Token,
        true,
        true,
        0,
    ),
    field(
        "token_type",
        "Token type",
        CredentialFieldType::Text,
        false,
        false,
        1,
    ),
    field(
        "expires_at",
        "Expiration date",
        CredentialFieldType::Date,
        false,
        false,
        2,
    ),
    field(
        "url",
        "Issuer URL",
        CredentialFieldType::Url,
        false,
        false,
        3,
    ),
];
const LOGIN_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "username",
        "Username",
        CredentialFieldType::Username,
        true,
        false,
        0,
    ),
    field(
        "password",
        "Password",
        CredentialFieldType::Password,
        true,
        true,
        1,
    ),
    field("url", "URL", CredentialFieldType::Url, false, false, 2),
    field(
        "totp_seed",
        "TOTP seed",
        CredentialFieldType::TotpSeed,
        false,
        true,
        3,
    ),
    field(
        "email",
        "Email",
        CredentialFieldType::Email,
        false,
        false,
        4,
    ),
];
const DATABASE_FIELDS: &[TemplateFieldSpec] = &[
    field("host", "Host", CredentialFieldType::Text, true, false, 0),
    field_with_validation(
        "port",
        "Port",
        CredentialFieldType::Number,
        false,
        false,
        1,
        PORT_VALIDATION,
    ),
    field(
        "database",
        "Database",
        CredentialFieldType::Text,
        false,
        false,
        2,
    ),
    field(
        "username",
        "Username",
        CredentialFieldType::Username,
        false,
        false,
        3,
    ),
    field(
        "password",
        "Password",
        CredentialFieldType::Password,
        false,
        true,
        4,
    ),
    field(
        "connection_uri",
        "Connection URI",
        CredentialFieldType::ConnectionUri,
        false,
        true,
        5,
    ),
];
const CONNECTION_STRING_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "connection_uri",
        "Connection URI",
        CredentialFieldType::ConnectionUri,
        true,
        true,
        0,
    ),
    field(
        "username",
        "Username",
        CredentialFieldType::Username,
        false,
        false,
        1,
    ),
    field(
        "password",
        "Password",
        CredentialFieldType::Password,
        false,
        true,
        2,
    ),
];
const ENVIRONMENT_VARIABLES_FIELDS: &[TemplateFieldSpec] = &[field(
    "variables",
    "Environment variables",
    CredentialFieldType::EnvironmentMap,
    true,
    true,
    0,
)];
const OAUTH_CREDENTIALS_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "client_id",
        "Client ID",
        CredentialFieldType::Text,
        true,
        false,
        0,
    ),
    field(
        "client_secret",
        "Client secret",
        CredentialFieldType::Secret,
        true,
        true,
        1,
    ),
    field(
        "access_token",
        "Access token",
        CredentialFieldType::Token,
        false,
        true,
        2,
    ),
    field(
        "redirect_url",
        "Redirect URL",
        CredentialFieldType::Url,
        false,
        false,
        3,
    ),
];
const CLOUD_CREDENTIALS_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "access_key_id",
        "Access key ID",
        CredentialFieldType::Username,
        true,
        false,
        0,
    ),
    field(
        "secret_access_key",
        "Secret access key",
        CredentialFieldType::ApiKey,
        true,
        true,
        1,
    ),
    field(
        "session_token",
        "Session token",
        CredentialFieldType::Token,
        false,
        true,
        2,
    ),
    field(
        "region",
        "Region",
        CredentialFieldType::Text,
        false,
        false,
        3,
    ),
];
const SSH_CREDENTIALS_FIELDS: &[TemplateFieldSpec] = &[
    field("host", "Host", CredentialFieldType::Text, true, false, 0),
    field_with_validation(
        "port",
        "Port",
        CredentialFieldType::Number,
        false,
        false,
        1,
        PORT_VALIDATION,
    ),
    field(
        "username",
        "Username",
        CredentialFieldType::Username,
        true,
        false,
        2,
    ),
    field(
        "private_key",
        "Private key",
        CredentialFieldType::PrivateKey,
        true,
        true,
        3,
    ),
    field(
        "public_key",
        "Public key",
        CredentialFieldType::PublicKey,
        false,
        false,
        4,
    ),
];
const CERTIFICATE_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "certificate",
        "Certificate",
        CredentialFieldType::Certificate,
        true,
        false,
        0,
    ),
    field(
        "private_key",
        "Private key",
        CredentialFieldType::PrivateKey,
        false,
        true,
        1,
    ),
    field(
        "chain",
        "Certificate chain",
        CredentialFieldType::MultilineText,
        false,
        false,
        2,
    ),
    field(
        "expires_at",
        "Expiration date",
        CredentialFieldType::Date,
        false,
        false,
        3,
    ),
];
const TOTP_SECRET_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "seed",
        "TOTP seed",
        CredentialFieldType::TotpSeed,
        true,
        true,
        0,
    ),
    field(
        "issuer",
        "Issuer",
        CredentialFieldType::Text,
        false,
        false,
        1,
    ),
    field(
        "account",
        "Account",
        CredentialFieldType::Username,
        false,
        false,
        2,
    ),
];
const RECOVERY_CODES_FIELDS: &[TemplateFieldSpec] = &[
    field(
        "codes",
        "Recovery codes",
        CredentialFieldType::RecoveryCodes,
        true,
        true,
        0,
    ),
    field(
        "account",
        "Account",
        CredentialFieldType::Username,
        false,
        false,
        1,
    ),
];
const JSON_CREDENTIAL_FIELDS: &[TemplateFieldSpec] = &[field(
    "json",
    "JSON credential",
    CredentialFieldType::Json,
    true,
    true,
    0,
)];
const SECURE_TEXT_FIELDS: &[TemplateFieldSpec] = &[field(
    "text",
    "Secure text",
    CredentialFieldType::MultilineText,
    true,
    true,
    0,
)];

/// The immutable registry of exactly sixteen built-in templates.
pub(crate) const BUILTIN_TEMPLATES: &[TemplateSpec] = &[
    TemplateSpec {
        id: "generic-secret",
        display_name: "Generic secret",
        description: "A single sensitive secret with optional notes.",
        category: "secret",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: GENERIC_SECRET_FIELDS,
    },
    TemplateSpec {
        id: "api-key",
        display_name: "API key",
        description: "A service API key and its operational metadata.",
        category: "secret",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: API_KEY_FIELDS,
    },
    TemplateSpec {
        id: "access-token",
        display_name: "Access token",
        description: "An OAuth or service access token.",
        category: "secret",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: ACCESS_TOKEN_FIELDS,
    },
    TemplateSpec {
        id: "login",
        display_name: "Login",
        description: "Username/password login material with optional URL and TOTP seed.",
        category: "identity",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: LOGIN_FIELDS,
    },
    TemplateSpec {
        id: "database",
        display_name: "Database",
        description: "Database host, account, password, and optional connection URI.",
        category: "database",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: DATABASE_FIELDS,
    },
    TemplateSpec {
        id: "connection-string",
        display_name: "Connection string",
        description: "A connection URI with optional account material.",
        category: "database",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: CONNECTION_STRING_FIELDS,
    },
    TemplateSpec {
        id: "environment-variables",
        display_name: "Environment variables",
        description: "A named environment-variable map.",
        category: "application",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: ENVIRONMENT_VARIABLES_FIELDS,
    },
    TemplateSpec {
        id: "oauth-credentials",
        display_name: "OAuth credentials",
        description: "OAuth client identifier, client secret, and token material.",
        category: "identity",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: OAUTH_CREDENTIALS_FIELDS,
    },
    TemplateSpec {
        id: "cloud-credentials",
        display_name: "Cloud credentials",
        description: "Cloud access-key material and region metadata.",
        category: "cloud",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: CLOUD_CREDENTIALS_FIELDS,
    },
    TemplateSpec {
        id: "ssh-credentials",
        display_name: "SSH credentials",
        description: "SSH host, username, and key material.",
        category: "identity",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: SSH_CREDENTIALS_FIELDS,
    },
    TemplateSpec {
        id: "certificate",
        display_name: "Certificate",
        description: "Certificate material with optional private key and chain.",
        category: "certificate",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: CERTIFICATE_FIELDS,
    },
    TemplateSpec {
        id: "totp-secret",
        display_name: "TOTP secret",
        description: "Time-based one-time-password seed and account metadata.",
        category: "identity",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: TOTP_SECRET_FIELDS,
    },
    TemplateSpec {
        id: "recovery-codes",
        display_name: "Recovery codes",
        description: "One or more account recovery codes.",
        category: "recovery",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: RECOVERY_CODES_FIELDS,
    },
    TemplateSpec {
        id: "json-credential",
        display_name: "JSON credential",
        description: "A structured JSON credential document.",
        category: "secret",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: JSON_CREDENTIAL_FIELDS,
    },
    TemplateSpec {
        id: "secure-text",
        display_name: "Secure text",
        description: "A sensitive multiline text secret.",
        category: "secret",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: SECURE_TEXT_FIELDS,
    },
    TemplateSpec {
        id: "custom",
        display_name: "Custom credential",
        description: "A credential composed entirely of inline custom fields.",
        category: "custom",
        schema_version: 1,
        custom_fields_allowed: true,
        fields: &[],
    },
];

/// Looks up one built-in template by public template id.
#[must_use]
pub(crate) fn builtin_template(id: &str) -> Option<&'static TemplateSpec> {
    BUILTIN_TEMPLATES.iter().find(|template| template.id == id)
}

/// Validates registry coherence. This is used by tests and service startup
/// assertions rather than silently trusting static data.
pub(crate) fn validate_builtin_templates() -> Result<(), CredentialError> {
    if BUILTIN_TEMPLATES.len() != 16 {
        return Err(CredentialError::Internal);
    }
    let mut ids = std::collections::BTreeSet::new();
    for template in BUILTIN_TEMPLATES {
        if template.schema_version != 1
            || template.id.is_empty()
            || !template
                .id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            || !ids.insert(template.id)
        {
            return Err(CredentialError::Internal);
        }
        let mut keys = std::collections::BTreeSet::new();
        let mut sort_orders = std::collections::BTreeSet::new();
        for field in template.fields {
            validate_field_key(field.key).map_err(|_| CredentialError::Internal)?;
            if !keys.insert(field.key) || !sort_orders.insert(field.sort_order) {
                return Err(CredentialError::Internal);
            }
            if field.field_type.inherently_sensitive() && !field.sensitive {
                return Err(CredentialError::Internal);
            }
            let validation = field.validation;
            if validation.min_length.is_some_and(|minimum| {
                validation
                    .max_length
                    .is_some_and(|maximum| minimum > maximum)
            }) || validation
                .minimum
                .is_some_and(|minimum| validation.maximum.is_some_and(|maximum| minimum > maximum))
                || validation
                    .pattern
                    .is_some_and(|name| !matches!(name, "url" | "email" | "isoDate"))
                || validation.allowed_schemes.len() > 8
                || validation.allowed_schemes.iter().any(|scheme| {
                    scheme.is_empty()
                        || !scheme.bytes().all(|byte| {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'+' | b'-' | b'.')
                        })
                })
            {
                return Err(CredentialError::Internal);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BUILTIN_TEMPLATES, builtin_template, validate_builtin_templates};
    use crate::modules::credential::domain::CredentialFieldType;

    #[test]
    fn registry_contains_exactly_sixteen_coherent_templates() {
        validate_builtin_templates().unwrap();
        assert_eq!(BUILTIN_TEMPLATES.len(), 16);
        for id in [
            "generic-secret",
            "api-key",
            "access-token",
            "login",
            "database",
            "connection-string",
            "environment-variables",
            "oauth-credentials",
            "cloud-credentials",
            "ssh-credentials",
            "certificate",
            "totp-secret",
            "recovery-codes",
            "json-credential",
            "secure-text",
            "custom",
        ] {
            assert!(builtin_template(id).is_some(), "missing {id}");
        }
    }

    #[test]
    fn registry_uses_only_supported_field_types() {
        for template in BUILTIN_TEMPLATES {
            for field in template.fields {
                assert!(CredentialFieldType::ALL.contains(&field.field_type));
                assert!(field.key.len() <= 128);
                assert!(template.legacy_group_id().len() <= 128);
                assert!(template.legacy_template_id().len() <= 128);
                assert!(template.legacy_field_id(field.key).len() <= 128);
            }
        }
    }
}
