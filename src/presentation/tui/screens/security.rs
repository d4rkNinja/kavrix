//! Security and key-management overview. The first screen is deliberately
//! operational: whether the key file is present and protected, whether the
//! profile binding matches, whether authenticated verification has run, and
//! what needs attention. Cryptographic identifiers and KDF parameters are
//! available through an explicit disclosure rather than dominating the page.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use crate::modules::key::KeyStatus;
use crate::modules::security::{CryptoInformation, SecurityInspection};

use super::super::components::{cell, pane_block};
use super::super::state::AppState;
use super::super::theme::Theme;

fn heading(theme: Theme) -> Style {
    theme.title()
}

fn flag(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn tri_state(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "matches",
        Some(false) => "does not match",
        None => "unknown",
    }
}

fn line(label: &str, value: impl AsRef<str>, style: Style) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label}: "), style),
        Span::raw(cell(value.as_ref())),
    ])
}

fn section(lines: &mut Vec<Line<'static>>, title: &str, theme: Theme) {
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(cell(title), heading(theme))));
}

/// Renders the security/key-management overview. Every service projection is
/// secret-free by contract; rendered strings are still sanitized like every
/// other TUI surface.
#[allow(clippy::too_many_lines)] // One flat operational summary plus one disclosure.
pub(super) fn render(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let block = pane_block(" Security and key management ", theme, true);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let dim = theme.hint();
    let danger = theme.danger_style();
    let mut lines: Vec<Line<'static>> = Vec::new();

    if let Some(error) = &state.security.error {
        lines.push(Line::from(Span::styled(
            cell(&format!("Inspection error: {error}")),
            danger,
        )));
    }

    match &state.security.inspection {
        Some(inspection) => render_inspection(&mut lines, state, inspection, theme),
        None if state.security.error.is_none() => {
            lines.push(Line::from(Span::styled(
                "Security inspection is unavailable. Press R to retry.",
                dim,
            )));
        }
        None => {}
    }

    render_verification(&mut lines, state, theme);
    render_receipt(&mut lines, state, theme);

    section(&mut lines, "Next actions", theme);
    lines.push(Line::from(Span::styled(
        if state.security.details_expanded {
            "d hide technical details · v verify integrity · V verify key file · : key operations · Esc back"
        } else {
            "d show technical details · v verify integrity · V verify key file · : key operations · Esc back"
        },
        dim,
    )));

    let height = usize::from(inner.height);
    let max_scroll = lines.len().saturating_sub(height);
    state.security.clamp_scroll(max_scroll);
    let scroll = state.security.scroll.get().min(max_scroll);
    let visible: Vec<Line<'static>> = lines.into_iter().skip(scroll).take(height).collect();
    frame.render_widget(Paragraph::new(visible).wrap(Wrap { trim: false }), inner);
}

fn render_inspection(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    inspection: &SecurityInspection,
    theme: Theme,
) {
    render_protection(lines, state, inspection, theme);
    render_warnings(lines, inspection, theme);
    if state.security.details_expanded {
        render_technical_details(lines, inspection, theme);
    }
}

fn render_protection(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    inspection: &SecurityInspection,
    theme: Theme,
) {
    let key = &inspection.status.key;
    section(lines, "Protection status", theme);
    lines.push(line(
        "Key file",
        format!(
            "{} · owner-only protection {} · armor valid {}",
            if key.file_exists {
                "present"
            } else {
                "missing"
            },
            flag(key.file_protected),
            flag(key.armor_valid)
        ),
        theme.body(),
    ));
    lines.push(line(
        "Profile binding",
        tri_state(key.database_binding_matches_profile),
        match key.database_binding_matches_profile {
            Some(true) => theme.body(),
            Some(false) => theme.danger_style(),
            None => theme.hint(),
        },
    ));
    lines.push(line(
        "Integrity verification",
        if state.security.integrity_verification.is_some() {
            "verified in this session"
        } else {
            "not run; press v to verify"
        },
        if state.security.integrity_verification.is_some() {
            theme.body()
        } else {
            theme.hint()
        },
    ));
    lines.push(line("Key authentication", key.authentication, theme.hint()));
}

fn render_warnings(lines: &mut Vec<Line<'static>>, inspection: &SecurityInspection, theme: Theme) {
    if inspection.status.warnings.is_empty() {
        return;
    }
    section(lines, "Warnings", theme);
    for warning in &inspection.status.warnings {
        lines.push(Line::from(Span::styled(
            format!("! {}", cell(warning)),
            theme.hint(),
        )));
    }
}

fn render_technical_details(
    lines: &mut Vec<Line<'static>>,
    inspection: &SecurityInspection,
    theme: Theme,
) {
    render_crypto_suite(lines, &inspection.status.crypto, theme);
    render_key_file_details(lines, &inspection.status.key, theme);
    render_protection_model(lines, inspection, theme);
}

fn render_crypto_suite(lines: &mut Vec<Line<'static>>, crypto: &CryptoInformation, theme: Theme) {
    section(lines, "Technical details · cryptographic suite", theme);
    lines.push(line(
        "Algorithms",
        format!(
            "AEAD {} · KDF {} · HKDF {} · revision {}",
            crypto.authenticated_encryption,
            crypto.key_derivation,
            crypto.purpose_derivation,
            crypto.revision_authentication
        ),
        theme.hint(),
    ));
    lines.push(line(
        "Primitives",
        format!(
            "digest {} · randomness {} · key {} bytes · nonce {} · tag {}",
            crypto.integrity_digest,
            crypto.randomness,
            crypto.key_bytes,
            crypto.nonce_bytes,
            crypto.authentication_tag_bytes
        ),
        theme.hint(),
    ));
    lines.push(line(
        "Argon2id bounds",
        format!(
            "memory {}-{} KiB · passes {}-{} · parallelism {}-{}",
            crypto.argon2id_memory_kib_range.0,
            crypto.argon2id_memory_kib_range.1,
            crypto.argon2id_passes_range.0,
            crypto.argon2id_passes_range.1,
            crypto.argon2id_parallelism_range.0,
            crypto.argon2id_parallelism_range.1
        ),
        theme.hint(),
    ));
    lines.push(line(
        "Formats",
        format!(
            "database envelope {} · owner key versions {} / {} · anchor v{} · salt {} / {}",
            crypto.database_envelope_format,
            crypto.owner_key_file_versions[0],
            crypto.owner_key_file_versions[1],
            crypto.revision_anchor_format_version,
            crypto.argon2id_salt_bytes,
            crypto.hkdf_salt_bytes
        ),
        theme.hint(),
    ));
    lines.push(line(
        "Envelope bound",
        format!(
            "maximum ciphertext {} bytes",
            crypto.maximum_envelope_ciphertext_bytes
        ),
        theme.hint(),
    ));
}

fn render_key_file_details(lines: &mut Vec<Line<'static>>, key: &KeyStatus, theme: Theme) {
    section(lines, "Technical details · key file", theme);
    lines.push(line(
        "Identity",
        format!(
            "profile {} · key file {} · database {} · slot {}",
            key.profile_id,
            key.key_file,
            key.database_id.as_deref().unwrap_or("unknown"),
            key.key_slot_id.as_deref().unwrap_or("unknown")
        ),
        theme.hint(),
    ));
    lines.push(line(
        "Key parameters",
        format!(
            "format {} · KDF memory {} KiB · passes {} · parallelism {} · supported {}",
            key.format_version
                .map_or_else(|| "unknown".to_owned(), |version| format!("v{version}")),
            key.kdf_memory_kib
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            key.kdf_passes
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            key.kdf_parallelism
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            flag(key.kdf_parameters_supported)
        ),
        theme.hint(),
    ));
    lines.push(line(
        "Revision anchor",
        format!(
            "{} · exists {} · protected {}",
            key.anchor_file,
            flag(key.anchor_exists),
            flag(key.anchor_protected)
        ),
        theme.hint(),
    ));
}

fn render_protection_model(
    lines: &mut Vec<Line<'static>>,
    inspection: &SecurityInspection,
    theme: Theme,
) {
    section(lines, "Technical details · protection model", theme);
    lines.push(Line::from(Span::styled(
        cell(inspection.vault_isolation),
        theme.hint(),
    )));
    lines.push(Line::from(Span::styled(
        cell(inspection.key_hierarchy),
        theme.hint(),
    )));
    lines.push(line(
        "Read-only inspection",
        format!(
            "authenticated {} · integrity status {}",
            flag(inspection.inspection_authenticated),
            inspection.status.integrity_verification
        ),
        theme.hint(),
    ));
}

fn render_verification(lines: &mut Vec<Line<'static>>, state: &AppState, theme: Theme) {
    let key = state.security.key_verification.as_ref();
    let integrity = state.security.integrity_verification.as_ref();
    if key.is_none() && integrity.is_none() {
        return;
    }

    section(lines, "Authenticated verification", theme);
    if let Some(verification) = key {
        lines.push(line(
            "Key file",
            format!(
                "passphrase {} · binding {} · database access {} · catalog {} · vaults {} ({}) · anchor {}",
                flag(verification.passphrase_authenticated),
                flag(verification.binding_verified),
                flag(verification.database_access_verified),
                flag(verification.catalog_verified),
                flag(verification.vaults_verified),
                verification.vault_count,
                flag(verification.anchor_verified)
            ),
            theme.body(),
        ));
        if state.security.details_expanded {
            lines.push(line(
                "Key identity",
                format!(
                    "profile {} · database {} · slot {} · format v{} · revision {}",
                    verification.profile_id,
                    verification.database_id,
                    verification.key_slot_id,
                    verification.format_version,
                    verification.database_revision
                ),
                theme.hint(),
            ));
        }
    }
    if let Some(verification) = integrity {
        lines.push(line(
            "Security and integrity",
            format!(
                "{} · catalog {} · vaults {} · revision anchor {}",
                verification.result,
                flag(verification.catalog_verified),
                flag(verification.vaults_verified),
                flag(verification.revision_anchor_verified)
            ),
            theme.body(),
        ));
        if state.security.details_expanded {
            lines.push(line(
                "Verified database",
                format!(
                    "{} · revision {} · vaults {}",
                    verification.key.database_id,
                    verification.key.database_revision,
                    verification.key.vault_count
                ),
                theme.hint(),
            ));
        }
    }
}

fn render_receipt(lines: &mut Vec<Line<'static>>, state: &AppState, theme: Theme) {
    let Some(receipt) = &state.security.operation_receipt else {
        return;
    };
    section(lines, "Last key operation", theme);
    lines.push(line(
        "Result",
        format!(
            "verified {} · {}",
            flag(receipt.verified),
            receipt.semantics
        ),
        theme.body(),
    ));
    if state.security.details_expanded {
        lines.push(line(
            "Destination",
            format!(
                "profile {} · database {} · slot {} · key file {} · format v{}",
                receipt.profile_id,
                receipt.database_id,
                receipt.key_slot_id,
                receipt.key_file,
                receipt.format_version
            ),
            theme.hint(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::tri_state;

    #[test]
    fn binding_tri_state_is_explicit_not_inferred() {
        assert_eq!(tri_state(Some(true)), "matches");
        assert_eq!(tri_state(Some(false)), "does not match");
        assert_eq!(tri_state(None), "unknown");
    }
}
