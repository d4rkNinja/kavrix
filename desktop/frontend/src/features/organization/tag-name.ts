/**
 * Convenience-only mirror of the engine's tag-name rules for form feedback.
 *
 * The Rust engine is authoritative: names are 1–64 bytes, may not carry
 * surrounding whitespace or control characters, and duplicates are compared
 * after NFKC normalization, trimming, and lowercasing
 * (`src/modules/credential/domain.rs` `validate_tag`,
 * `src/modules/credential/legacy.rs` `normalize_organization_name`).
 * This helper exists so forms can explain a rejection before the round trip;
 * it never gates persistence by itself — the engine still decides.
 */

/**
 * Normalize exactly like the engine comparison key. `String.toLowerCase`
 * differs from Rust `to_lowercase` for a handful of code points (final
 * sigma, dotted capital I), which is acceptable for a UX hint: the engine
 * remains the authority on duplicates.
 */
export function normalizeTagName(name: string): string {
  return name.normalize("NFKC").trim().toLowerCase()
}

export const TAG_NAME_MAX_BYTES = 64

const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/

export type TagNameIssue =
  | { kind: "empty" }
  | { kind: "surrounding-whitespace" }
  | { kind: "control-characters" }
  | { kind: "too-long"; bytes: number }
  | { kind: "duplicate"; name: string }

/**
 * Validate a candidate tag name against the engine rules plus (when
 * `existing` is given) the normalized names already in the vault.
 * `excludeId` lets a rename keep its own normalized form.
 * Returns `null` when the name is acceptable.
 */
export function tagNameIssue(
  name: string,
  existing: Iterable<{ id: string; name: string; normalizedName: string }>,
  excludeId?: string,
): TagNameIssue | null {
  if (name.length === 0) return { kind: "empty" }
  if (name !== name.trim()) return { kind: "surrounding-whitespace" }
  if (CONTROL_CHARS.test(name)) return { kind: "control-characters" }
  const bytes = new TextEncoder().encode(name).length
  if (bytes > TAG_NAME_MAX_BYTES) return { kind: "too-long", bytes }
  const normalized = normalizeTagName(name)
  if (normalized.length === 0) return { kind: "empty" }
  for (const tag of existing) {
    if (tag.id === excludeId) continue
    if (tag.normalizedName === normalized) return { kind: "duplicate", name: tag.name }
  }
  return null
}

export function tagNameIssueMessage(issue: TagNameIssue): string {
  switch (issue.kind) {
    case "empty":
      return "Enter a tag name."
    case "surrounding-whitespace":
      return "Remove leading and trailing spaces."
    case "control-characters":
      return "Tag names cannot contain control characters."
    case "too-long":
      return `Tag names can be at most ${TAG_NAME_MAX_BYTES} bytes (this one is ${issue.bytes}).`
    case "duplicate":
      return `A tag named “${issue.name}” already exists.`
  }
}
