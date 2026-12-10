import { describe, expect, it } from "vitest"

import type { CredentialField } from "@/features/credentials/contracts"
import { fieldMetaLine, fieldTypeLabel, fieldValidity, isReferenceUsable } from "./field-validity"

function makeField(overrides: Partial<CredentialField> = {}): CredentialField {
  return {
    id: "field_1",
    key: "password",
    label: "Password",
    fieldType: "password",
    origin: "template",
    required: false,
    sensitive: true,
    repeatable: false,
    copyable: true,
    searchableLocally: false,
    showInPreview: false,
    copyPolicy: "confirm",
    revealPolicy: "timed",
    reauthenticationPolicy: "never",
    exportPolicy: "never",
    sortOrder: 0,
    validation: {},
    valueState: { kind: "present", redacted: true, elementCount: 1 },
    ...overrides,
  }
}

describe("fieldValidity", () => {
  it("is usable when a value is stored and policies allow injection", () => {
    const validity = fieldValidity(makeField())
    expect(validity.usability).toBe("usable")
    expect(validity.label).toBe("Usable")
    expect(isReferenceUsable(makeField())).toBe(true)
  })

  it("notes the per-run confirmation for confirm-policy fields", () => {
    const validity = fieldValidity(makeField({ revealPolicy: "confirm" }))
    expect(validity.usability).toBe("usable")
    expect(validity.label).toBe("Usable — asks once per run")
    expect(validity.detail).toBeUndefined()
  })

  it("blocks fields whose policy never allows injection", () => {
    const never = fieldValidity(makeField({ revealPolicy: "never" }))
    expect(never.usability).toBe("blocked-policy")
    expect(never.label).toBe("Blocked by policy")
    const reauth = fieldValidity(makeField({ reauthenticationPolicy: "always" }))
    expect(reauth.usability).toBe("blocked-policy")
    expect(isReferenceUsable(makeField({ revealPolicy: "never" }))).toBe(false)
  })

  it("flags missing and unreadable values as not injectable", () => {
    expect(fieldValidity(makeField({ valueState: { kind: "missing" } })).usability).toBe(
      "missing-value",
    )
    expect(fieldValidity(makeField({ valueState: { kind: "unreadable" } })).usability).toBe(
      "missing-value",
    )
    expect(fieldValidity(makeField({ valueState: { kind: "missing" } })).label).toBe(
      "No value stored",
    )
  })

  it("treats an empty stored value as its own state", () => {
    const validity = fieldValidity(makeField({ valueState: { kind: "empty" } }))
    expect(validity.usability).toBe("empty-value")
    expect(validity.label).toBe("Empty value")
  })

  it("policies win over value checks", () => {
    const validity = fieldValidity(
      makeField({ revealPolicy: "never", valueState: { kind: "missing" } }),
    )
    expect(validity.usability).toBe("blocked-policy")
  })
})

describe("field labels", () => {
  it("labels every field type without leaking snake-case ids", () => {
    expect(fieldTypeLabel("api-key")).toBe("API key")
    expect(fieldTypeLabel("connection-string")).toBe("Connection string")
    expect(fieldTypeLabel("totp-secret")).toBe("TOTP secret")
    expect(fieldTypeLabel("environment-map")).toBe("Environment map")
  })

  it("builds a metadata line from type, sensitivity, and validity", () => {
    expect(fieldMetaLine(makeField())).toBe("Password · Sensitive · Usable")
    expect(fieldMetaLine(makeField({ sensitive: false, valueState: { kind: "missing" } }))).toBe(
      "Password · Not sensitive · No value stored",
    )
  })
})
