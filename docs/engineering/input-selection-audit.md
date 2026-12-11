# Input selection audit

Evidence date: 2026-12-10. Scope: production desktop screens, dialogs,
drawers, settings, onboarding, and context-menu destinations under
`desktop/frontend/src/features`. Development-only showcase/preview files are
not production input surfaces.

## Shared selection components

| Component | Owner | Contract |
|---|---|---|
| `ColorPicker` | `components/pickers/ColorPicker.tsx` | Curated 12-color palette, no-color/default reset, accessible swatch names, keyboard radiogroup navigation, optional live entity preview, advanced custom `#rrggbb` entry and native color control. HEX text exists only inside the advanced section. Legacy stored values remain selectable but unsafe CSS text is never injected into styles. |
| `IconPicker` | `components/pickers/IconPicker.tsx` | Curated Lucide catalog, trigger glyph instead of raw identifier, search over labels/ids/keywords, categories, local-only recents, no-icon reset, selected state, keyboard navigation. The catalog is explicit and bounded rather than rendering all of Lucide. |
| `IconColorPicker` | `components/pickers/IconColorPicker.tsx` | Single unified icon+color editor used by projects and folders. |
| `EntityAppearancePreview` | `components/pickers/EntityAppearancePreview.tsx` | Shared live glyph/color/name preview matching sidebar/list identity rendering. |
| `EntityIcon` | `components/pickers/EntityIcon.tsx` | Single glyph renderer; unknown legacy identifiers fall back to the default glyph and never leak raw text. |
| `DateTimePicker` | `components/ui/date-time-picker.tsx` | Calendar popover plus local time controls; callers store canonical ISO values. Dashboard custom ranges use the shared range calendar. |
| `FolderPicker` | `features/organization/components/FolderPicker.tsx` | Searchable hierarchical authorized folder selector with keyboard navigation and optional inline creation. |
| `TagPicker` | `features/organization/components/TagPicker.tsx` | Searchable multi-select managed-tag picker with chips, create behavior only where creation is valid, and engine-backed colors. |
| `CredentialReferencePicker` | `features/projects/components/CredentialReferencePicker.tsx` | Server-filtered authorized credential/field selector; reads metadata only and never retrieves secret values. |
| `PathInput` | `components/ui/path-input.tsx` | Manual path entry plus an injected native file/directory picker callback; presentation-only and IPC-free. |

## Color and icon audit result

No production manual free-text input for an entity color or icon identifier
remains in the audited frontend. Projects and folders use `IconColorPicker`;
tags use `TagColorPicker`, a thin tag-preview specialization over the shared
`ColorPicker`. Environments do not have icon or color fields in the Rust
project model, so there is no environment appearance input to replace.
Appearance accent/theme selections are fixed design-system enumerations
rendered as visual pressed-state choices rather than arbitrary entity colors;
they intentionally do not accept custom HEX values because appearance tokens
must remain centralized.

Rust stores project/folder icon and color and tag color as optional opaque
text bounded to 64 bytes. The desktop therefore does not tighten the storage
contract: catalog ids and normalized hex are UX output only, legacy values
continue to round-trip, and renderers sanitize/fallback rather than rewriting
vault data. Engine validation remains authoritative.

## Other input classes

- Dates/timestamps: credential expiration and date fields use
  `DateTimePicker`; dashboard custom ranges use a visual range calendar. No
  raw ISO timestamp entry is required.
- Fixed enumerations: selects, segmented controls, toggle groups, or visual
  choice cards are already used for modes, strategies, environment selection,
  appearance presets, fonts, density, motion, and execution options.
- Boolean values: checkboxes/switches are used; no boolean text parsing was
  found in production forms.
- Folders/tags/credential references: use the shared selectors above.
- File/directory paths: onboarding artifact fields already combine native
  pickers with advanced manual entry. Project roots/run working directories
  use the project directory picker plus manual override. Security key-copy,
  share-key, recovery-kit, owner-key override, and configuration-directory
  fields now use `PathInput` with native picker access while preserving
  manual entry. Relative portable path segments and executable arguments
  intentionally remain manual because a native absolute-path picker cannot
  represent their contract.
- Secret values, names, descriptions, commands, numeric timeouts, variable
  names, and free-form note/credential content remain manual because they are
  genuinely textual or secret-entry inputs.

## IPC picker note

`onboarding_pick_file` now accepts an optional backward-compatible `mode`:
`save` remains the historical default for artifact creation, while `open`
selects an existing protected artifact. The command still returns only a
user-selected path or `null`; it grants no arbitrary webview filesystem
capability and performs no business validation authority.

## Residual risks

Native picker behavior cannot be fully verified in jsdom. The audited evidence
covers component/unit behavior and typed IPC transport, not a human-driven
native Windows file dialog. Appearance accent choices are intentionally not
arbitrary colors; introducing arbitrary appearance colors would require a
separate design-system decision rather than reusing entity color storage.
