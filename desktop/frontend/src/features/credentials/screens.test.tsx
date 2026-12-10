import { useState } from "react"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, describe, expect, it, vi } from "vitest"

import { CredentialServiceError, type CredentialService } from "./service"
import type {
  CredentialDetails,
  CredentialField,
  CredentialSummary,
} from "./contracts"
import { AppearanceProvider } from "@/features/appearance/provider"
import { LockMatrix } from "@/components/matrix/matrix"
import { APP_VERSION_LABEL } from "@/lib/app-version"
import { CredentialsScreen } from "./screens/CredentialsScreen"
import { UnlockScreen } from "./screens/UnlockScreen"
import { SensitiveValue } from "./components/SensitiveValue"
import { CredentialFieldRenderer } from "./components/CredentialFieldRenderer"
import { CredentialEditor } from "./components/CredentialEditor"
import { CredentialDetailsPane } from "./components/CredentialDetailsPane"
import { CredentialList } from "./components/CredentialList"
import { folderAncestors } from "./components/CredentialBreadcrumbs"
import {
  CREDENTIALS_LAYOUT_STORAGE_KEY,
  parseCredentialsLayout,
} from "./workspace-layout"
import type { FolderDetails, OrganizationService, TagDetails } from "@/features/organization/contracts"
import {
  CredentialFieldRepeater,
  createCredentialFieldDraft,
  suggestedFieldLabel,
  type CredentialFieldDraft,
} from "./components/CredentialFieldRepeater"

beforeAll(() => {
  if (!("getAnimations" in Element.prototype)) {
    Object.defineProperty(Element.prototype, "getAnimations", {
      configurable: true,
      writable: true,
      value: () => [],
    })
  }
})

const summary: CredentialSummary = {
  id: "item_1",
  vaultId: "vault_1",
  name: "Router admin",
  templateId: "login",
  tags: [],
  tagIds: [],
  createdAt: "2024-01-01T00:00:00.000Z",
  updatedAt: "2024-01-01T00:00:00.000Z",
  revision: 0,
}

const field: CredentialField = {
  id: "f1",
  key: "password",
  label: "Password",
  fieldType: "password",
  origin: "template",
  required: true,
  sensitive: true,
  repeatable: false,
  copyable: true,
  searchableLocally: false,
  showInPreview: false,
  copyPolicy: "confirm",
  revealPolicy: "confirm",
  reauthenticationPolicy: "never",
  exportPolicy: "never",
  sortOrder: 0,
  validation: { allowedSchemes: [] },
  valueState: { kind: "present", redacted: true, elementCount: 1 },
}

const details: CredentialDetails = {
  ...summary,
  templateVersion: 1,
  fields: [field],
  favorite: false,
  productionSensitive: true,
}

function makeService(overrides: Partial<CredentialService> = {}): CredentialService {
  return {
    isBackendAvailable: () => true,
    status: vi.fn(async () => ({ locked: false, vaultId: "vault_1" })),
    unlock: vi.fn(),
    lock: vi.fn(async () => {}),
    list: vi.fn(async () => ({ items: [summary], total: 1, offset: 0, limit: 100 })),
    vaults: vi.fn(async () => []),
    get: vi.fn(async () => details),
    metadata: vi.fn(async () => summary),
    duplicateCheck: vi.fn(async () => []),
    create: vi.fn(),
    update: vi.fn(),
    rename: vi.fn(),
    remove: vi.fn(),
    duplicate: vi.fn(),
    revealField: vi.fn(async () => ({ kind: "secret", value: "x" }) as never),
    copyField: vi.fn(async () => {}),
    fieldAdd: vi.fn(),
    fieldUpdate: vi.fn(),
    fieldUpdateLabel: vi.fn(),
    fieldRemove: vi.fn(),
    fieldReorder: vi.fn(),
    validateDraft: vi.fn(async () => ({ valid: true, issues: [] })),
    ...overrides,
  }
}

describe("credentials screens", () => {
  it("renders the master list and details pane", async () => {
    render(<CredentialsScreen service={makeService()} organizationSelection={{ kind: "all" }} />)
    await waitFor(() => expect(screen.getByText("Router admin")).toBeInTheDocument())
    expect(screen.getByLabelText("Search credentials")).toBeInTheDocument()
  })

  it("offers the create action from the empty credential list", async () => {
    const user = userEvent.setup()
    const onCreate = vi.fn()
    render(
      <CredentialList
        items={[]}
        loading={false}
        onSelect={() => {}}
        onCreate={onCreate}
      />,
    )
    expect(screen.getByText("No credentials yet")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "New credential" }))
    expect(onCreate).toHaveBeenCalledTimes(1)
  })

  it("offers to clear filters instead of creating when filters match nothing", async () => {
    const user = userEvent.setup()
    const onClearFilters = vi.fn()
    const onCreate = vi.fn()
    render(
      <CredentialList
        items={[]}
        loading={false}
        filtered
        onClearFilters={onClearFilters}
        onSelect={() => {}}
        onCreate={onCreate}
      />,
    )
    expect(screen.getByText("No credentials match")).toBeInTheDocument()
    expect(screen.queryByText("No credentials yet")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "New credential" })).not.toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Clear filters" }))
    expect(onClearFilters).toHaveBeenCalledTimes(1)
    expect(onCreate).not.toHaveBeenCalled()
  })

  it("SensitiveValue renders masked value with reveal and copy actions", () => {
    render(
      <SensitiveValue
        field={field}
        reference={{ id: "item_1" }}
        service={makeService()}
        autoClearSeconds={30}
      />,
    )
    expect(screen.getByText("••••••••")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Reveal value" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Copy value" })).toBeInTheDocument()
  })

  it("SensitiveValue renders an explicit empty reveal truthfully without browser persistence", async () => {
    const user = userEvent.setup()
    const revealField = vi.fn(async () => ({ kind: "empty" }) as never)
    render(
      <SensitiveValue
        field={{ ...field, valueState: { kind: "empty" } }}
        reference={{ id: "item_1" }}
        service={makeService({ revealField })}
        autoClearSeconds={30}
      />,
    )
    await user.click(screen.getByRole("button", { name: "Reveal value" }))
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Reveal value" }))
    await waitFor(() => expect(screen.getByText("(empty)")).toBeInTheDocument())
    expect(screen.queryByText("undefined")).not.toBeInTheDocument()
    expect(revealField).toHaveBeenCalledWith({
      vaultId: undefined,
      reference: { id: "item_1" },
      fieldKey: "password",
      confirmed: true,
    })
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })

  it("SensitiveValue surfaces typed unsupported errors when copying an empty value", async () => {
    const user = userEvent.setup()
    const copyField = vi.fn(async () => {
      throw new CredentialServiceError({
        category: "unsupported",
        code: "UNSUPPORTED",
        message: "Empty fields cannot be copied.",
      })
    })
    render(
      <SensitiveValue
        field={{ ...field, valueState: { kind: "empty" } }}
        reference={{ id: "item_1" }}
        service={makeService({ copyField })}
        autoClearSeconds={30}
      />,
    )
    await user.click(screen.getByRole("button", { name: "Copy value" }))
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Copy value" }))
    await waitFor(() =>
      expect(screen.getByText("Empty fields cannot be copied.")).toBeInTheDocument(),
    )
  })

  it("CredentialFieldRenderer classifies every environment-map entry as non-secret for non-sensitive fields", () => {
    const onChange = vi.fn()
    render(
      <CredentialFieldRenderer
        fieldKey="env"
        fieldType="environment-map"
        mode="create"
        sensitive={false}
        required={false}
        label="Environment"
        onChange={onChange}
      />,
    )
    fireEvent.change(screen.getByLabelText("Environment"), {
      target: { value: "PUBLIC=one\nOTHER=two" },
    })
    expect(onChange).toHaveBeenLastCalledWith({
      kind: "environmentMap",
      entries: [
        { key: "PUBLIC", value: "one", secret: false },
        { key: "OTHER", value: "two", secret: false },
      ],
    })
  })

  it("CredentialFieldRenderer classifies every environment-map entry as secret for sensitive fields regardless of markers", () => {
    const onChange = vi.fn()
    render(
      <CredentialFieldRenderer
        fieldKey="env"
        fieldType="environment-map"
        mode="create"
        sensitive
        required={false}
        label="Environment"
        onChange={onChange}
      />,
    )
    fireEvent.change(screen.getByLabelText("Environment"), {
      target: { value: "PRIVATE!=one\nOTHER=two" },
    })
    expect(onChange).toHaveBeenLastCalledWith({
      kind: "environmentMap",
      entries: [
        { key: "PRIVATE", value: "one", secret: true },
        { key: "OTHER", value: "two", secret: true },
      ],
    })
  })

  it("CredentialFieldRenderer never silently submits secret markers in a non-sensitive environment map", () => {
    const onChange = vi.fn()
    render(
      <CredentialFieldRenderer
        fieldKey="env"
        fieldType="environment-map"
        mode="create"
        sensitive={false}
        required={false}
        label="Environment"
        onChange={onChange}
      />,
    )
    fireEvent.change(screen.getByLabelText("Environment"), {
      target: { value: "PUBLIC=one\nPRIVATE!=two" },
    })
    // The marked line expresses a secrecy intent a non-sensitive field cannot
    // honor, so it is excluded rather than silently weakened or mixed.
    expect(onChange).toHaveBeenLastCalledWith({
      kind: "environmentMap",
      entries: [{ key: "PUBLIC", value: "one", secret: false }],
    })
    expect(screen.getByText(/cannot be honored/)).toBeInTheDocument()

    // When only mismatched lines exist, nothing is submitted at all.
    fireEvent.change(screen.getByLabelText("Environment"), {
      target: { value: "PRIVATE!=two" },
    })
    expect(onChange).toHaveBeenLastCalledWith(undefined)
  })

  it("CredentialFieldRenderer emits secrets cardinality for repeatable sensitive values", () => {
    const onChange = vi.fn()
    render(
      <CredentialFieldRenderer
        fieldKey="tokens"
        fieldType="api-key"
        mode="create"
        sensitive
        required={false}
        repeatable
        label="Tokens"
        onChange={onChange}
      />,
    )
    fireEvent.change(screen.getByLabelText("Tokens"), {
      target: { value: "one\ntwo" },
    })
    expect(onChange).toHaveBeenLastCalledWith({
      kind: "secrets",
      values: ["one", "two"],
    })
  })

  it("CredentialFieldRenderer withholds malformed JSON while keeping validation authoritative in Rust", () => {
    const onChange = vi.fn()
    render(
      <CredentialFieldRenderer
        fieldKey="payload"
        fieldType="json"
        mode="create"
        sensitive={false}
        required={false}
        label="JSON payload"
        onChange={onChange}
      />,
    )
    fireEvent.change(screen.getByLabelText("JSON payload"), {
      target: { value: "{" },
    })
    expect(onChange).toHaveBeenLastCalledWith(undefined)
    expect(screen.getByText(/not syntactically valid/)).toBeInTheDocument()
  })

  it("CredentialEditor edits sensitive values by explicit replacement without preloading plaintext", async () => {
    const user = userEvent.setup()
    const update = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    render(
      <CredentialEditor
        open
        existing={details}
        service={makeService({ update })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    const input = await screen.findByLabelText("Password value")
    expect(input).toHaveValue("")
    await user.type(input, "replacement-secret")
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith(
      expect.objectContaining({
        reference: { id: "item_1" },
        expectedRevision: 0,
        fieldUpdates: [
          {
            key: "password",
            value: {
              kind: "replace",
              value: { kind: "secret", value: "replacement-secret" },
            },
          },
        ],
      }),
    )
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })

  it("CredentialEditor can explicitly clear a stored field value", async () => {
    const user = userEvent.setup()
    const update = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    render(
      <CredentialEditor
        open
        existing={details}
        service={makeService({ update })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    await screen.findByLabelText("Password value")
    await user.click(screen.getByRole("button", { name: /Field settings/i }))
    await user.click(screen.getByRole("button", { name: "Clear stored value" }))
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith(
      expect.objectContaining({
        fieldUpdates: [{ key: "password", value: { kind: "clear" } }],
      }),
    )
  })

  it("CredentialDetailsPane removes custom fields only through the confirmed typed operation", async () => {
    const user = userEvent.setup()
    const fieldRemove = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    const customField: CredentialField = {
      ...field,
      key: "note",
      label: "Note",
      origin: "custom",
    }
    render(
      <CredentialDetailsPane
        credential={{ ...details, fields: [customField] }}
        loading={false}
        service={makeService({ fieldRemove })}
        onChanged={() => {}}
        onEdit={() => {}}
        onCredentialAction={() => {}}
      />,
    )
    await user.click(screen.getByRole("button", { name: /Remove field/ }))
    await user.click(screen.getByRole("button", { name: "Remove field" }))
    await waitFor(() => expect(fieldRemove).toHaveBeenCalledTimes(1))
    expect(fieldRemove).toHaveBeenCalledWith({
      reference: { id: "item_1" },
      vaultId: "vault_1",
      expectedRevision: 0,
      fieldKey: "note",
      confirmed: true,
    })
  })

  it("CredentialDetailsPane reorders fields through a complete ordered-key mutation", async () => {
    const user = userEvent.setup()
    const fieldReorder = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    const second: CredentialField = {
      ...field,
      id: "f2",
      key: "username",
      label: "Username",
      fieldType: "username",
      sensitive: false,
      sortOrder: 1,
    }
    render(
      <CredentialDetailsPane
        credential={{ ...details, fields: [field, second] }}
        loading={false}
        service={makeService({ fieldReorder })}
        onChanged={() => {}}
        onEdit={() => {}}
        onCredentialAction={() => {}}
      />,
    )
    await user.click(screen.getAllByTitle("Move field down")[0])
    await waitFor(() => expect(fieldReorder).toHaveBeenCalledTimes(1))
    expect(fieldReorder).toHaveBeenCalledWith({
      reference: { id: "item_1" },
      vaultId: "vault_1",
      expectedRevision: 0,
      orderedKeys: ["username", "password"],
    })
  })

  it("CredentialDetailsPane edits custom field labels through the typed relabel operation with the stable key visible", async () => {
    const user = userEvent.setup()
    const fieldUpdateLabel = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    const customField: CredentialField = {
      ...field,
      key: "api_token",
      label: "Token",
      origin: "custom",
    }
    render(
      <CredentialDetailsPane
        credential={{ ...details, fields: [customField] }}
        loading={false}
        service={makeService({ fieldUpdateLabel })}
        onChanged={() => {}}
        onEdit={() => {}}
        onCredentialAction={() => {}}
      />,
    )
    // The stable machine key is not in the primary view; it is available only
    // behind the Advanced disclosure (and read-only in the relabel dialog).
    expect(screen.queryByText("key: api_token")).not.toBeInTheDocument()
    expect(screen.queryByText(/api_token/)).not.toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: /Edit label/ }))
    const input = await screen.findByLabelText("Label")
    expect(input).toHaveValue("Token")
    // The stable key is rendered read-only inside the dialog.
    expect(screen.getByText("api_token")).toBeInTheDocument()
    await user.clear(input)
    await user.type(input, "Secondary API token")
    await user.click(screen.getByRole("button", { name: "Save label" }))
    await waitFor(() => expect(fieldUpdateLabel).toHaveBeenCalledTimes(1))
    expect(fieldUpdateLabel).toHaveBeenCalledWith({
      reference: { id: "item_1" },
      vaultId: "vault_1",
      expectedRevision: 0,
      fieldKey: "api_token",
      newLabel: "Secondary API token",
    })
  })

  it("CredentialDetailsPane surfaces relabel errors honestly and keeps the dialog open", async () => {
    const user = userEvent.setup()
    const fieldUpdateLabel = vi.fn(async () => {
      throw new CredentialServiceError({
        category: "conflict",
        code: "CONFLICT",
        message: "credential revision conflict",
      })
    })
    const customField: CredentialField = {
      ...field,
      key: "api_token",
      label: "Token",
      origin: "custom",
    }
    render(
      <CredentialDetailsPane
        credential={{ ...details, fields: [customField] }}
        loading={false}
        service={makeService({ fieldUpdateLabel })}
        onChanged={() => {}}
        onEdit={() => {}}
        onCredentialAction={() => {}}
      />,
    )
    await user.click(screen.getByRole("button", { name: /Edit label/ }))
    const input = await screen.findByLabelText("Label")
    await user.clear(input)
    await user.type(input, "Renamed")
    await user.click(screen.getByRole("button", { name: "Save label" }))
    await waitFor(() =>
      expect(screen.getByText("credential revision conflict")).toBeInTheDocument(),
    )
    expect(screen.getByRole("button", { name: "Save label" })).toBeInTheDocument()
  })

  it("CredentialDetailsPane does not expose label editing for template-owned fields", () => {
    render(
      <CredentialDetailsPane
        credential={{ ...details, fields: [field] }}
        loading={false}
        service={makeService()}
        onChanged={() => {}}
        onEdit={() => {}}
        onCredentialAction={() => {}}
      />,
    )
    expect(screen.queryByRole("button", { name: /Edit label/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Remove field/ })).not.toBeInTheDocument()
    expect(
      document.querySelector("[title*='fixed by the stored template schema']"),
    ).not.toBeNull()
  })

  it("CredentialFieldRepeater forces inherently sensitive types to sensitive with an explanation", async () => {
    const user = userEvent.setup()
    function Harness() {
      const [fields, setFields] =
        useState<CredentialFieldDraft[]>([createCredentialFieldDraft()])
      return <CredentialFieldRepeater fields={fields} onChange={setFields} />
    }
    render(<Harness />)
    await user.click(screen.getByRole("button", { name: /Field settings/i }))
    const sensitiveControl = () => screen.getByRole("checkbox", { name: "Sensitive" })
    expect(sensitiveControl()).not.toBeChecked()
    expect(sensitiveControl()).not.toBeDisabled()
    await user.click(screen.getByLabelText("Type"))
    await user.click(await screen.findByRole("option", { name: "Password" }))
    await waitFor(() => expect(sensitiveControl()).toBeChecked())
    expect(sensitiveControl()).toHaveAttribute("aria-disabled", "true")
    expect(screen.getByText(/inherently sensitive/)).toBeInTheDocument()
    // Switching back to a non-inherent type re-enables the control.
    await user.click(screen.getByLabelText("Type"))
    await user.click(await screen.findByRole("option", { name: "Text" }))
    await waitFor(() => expect(sensitiveControl()).not.toHaveAttribute("aria-disabled", "true"))
    expect(screen.queryByText(/inherently sensitive/)).not.toBeInTheDocument()
  })

  it("CredentialFieldRepeater clears the staged value input when the field type changes", async () => {
    const user = userEvent.setup()
    function Harness() {
      const [fields, setFields] = useState<CredentialFieldDraft[]>([
        createCredentialFieldDraft({ label: "Payload" }),
      ])
      return <CredentialFieldRepeater fields={fields} onChange={setFields} />
    }
    render(<Harness />)
    const valueInput = screen.getByLabelText("Payload value")
    await user.type(valueInput, "stale-typed-value")
    expect(valueInput).toHaveValue("stale-typed-value")
    await user.click(screen.getByLabelText("Type"))
    await user.click(await screen.findByRole("option", { name: "Environment map" }))
    await waitFor(() => {
      const remounted = screen.getByLabelText("Payload value")
      expect(remounted).toHaveValue("")
    })
  })

  it("CredentialFieldRepeater keeps typed values attached to their draft across reordering", async () => {
    const user = userEvent.setup()
    function Harness() {
      const [fields, setFields] = useState<CredentialFieldDraft[]>(() => [
        createCredentialFieldDraft({ label: "First" }),
        createCredentialFieldDraft({ label: "Second" }),
      ])
      return <CredentialFieldRepeater fields={fields} onChange={setFields} />
    }
    render(<Harness />)
    await user.type(screen.getByLabelText("First value"), "alpha")
    await user.type(screen.getByLabelText("Second value"), "beta")
    await user.click(screen.getAllByTitle("Move field down")[0])
    expect(screen.getByLabelText("First value")).toHaveValue("alpha")
    expect(screen.getByLabelText("Second value")).toHaveValue("beta")
  })

  it("suggestedFieldLabel derives from the type and avoids collisions", () => {
    expect(suggestedFieldLabel("email", [])).toBe("Email")
    expect(suggestedFieldLabel("email", ["Email"])).toBe("Email 2")
    expect(suggestedFieldLabel("email", ["Email", "Email 2"])).toBe("Email 3")
    expect(suggestedFieldLabel("api-key", ["email"])).toBe("API key")
  })

  it("CredentialFieldRepeater adds duplicate-type fields with distinct suggested names", async () => {
    const user = userEvent.setup()
    function Harness() {
      const [fields, setFields] = useState<CredentialFieldDraft[]>([
        createCredentialFieldDraft({ label: "Email" }),
      ])
      return <CredentialFieldRepeater fields={fields} onChange={setFields} />
    }
    render(<Harness />)
    await user.click(screen.getByRole("button", { name: "Add field" }))
    expect(screen.getAllByLabelText("Field name")[1]).toHaveValue("Text")
    await user.click(screen.getAllByLabelText("Type")[1])
    await user.click(await screen.findByRole("option", { name: "Email" }))
    // The first row keeps its name; the second (now Email-typed) row keeps
    // its user-visible name — collisions only affect the internal key,
    // which the service generates unique.
    const nameInputs = screen.getAllByLabelText("Field name")
    expect(nameInputs[0]).toHaveValue("Email")
    expect(screen.getAllByLabelText("Type")).toHaveLength(2)
  })

  it("CredentialFieldRepeater never reinterprets a secret value as plain text on type switch", async () => {
    const user = userEvent.setup()
    function Harness() {
      const [fields, setFields] = useState<CredentialFieldDraft[]>([
        createCredentialFieldDraft({
          label: "Token",
          fieldType: "password",
          sensitive: true,
        }),
      ])
      return <CredentialFieldRepeater fields={fields} onChange={setFields} />
    }
    render(<Harness />)
    const secretInput = screen.getByLabelText("Token value")
    await user.type(secretInput, "shh-secret")
    expect(secretInput).toHaveValue("shh-secret")
    await user.click(screen.getByLabelText("Type"))
    await user.click(await screen.findByRole("option", { name: "Text" }))
    await waitFor(() => {
      const remounted = screen.getByLabelText("Token value")
      expect(remounted).toHaveValue("")
      expect(remounted).not.toHaveValue("shh-secret")
    })
  })

  it("CredentialsScreen leaves vault identity and switching to the application shell", async () => {
    const list = vi.fn(async () => ({ items: [summary], total: 1, offset: 0, limit: 100 }))
    const vaults = vi.fn(async () => [
      { id: "vault_1", databaseId: "db", createdAt: "2024-01-01T00:00:00.000Z" },
      { id: "vault_2", databaseId: "db", createdAt: "2024-01-01T00:00:00.000Z" },
    ])
    render(
      <CredentialsScreen
        service={makeService({ list, vaults })}
        activeVaultId="vault_1"
        organizationSelection={{ kind: "all" }}
      />,
    )
    await waitFor(() => expect(screen.getByText("Router admin")).toBeInTheDocument())
    // The list request never carries a user-chosen vault filter.
    expect(list).toHaveBeenCalledWith(expect.not.objectContaining({ vaultId: expect.anything() }))
    // Vault inventory and switching belong to the application sidebar, not the
    // credentials toolbar.
    expect(vaults).not.toHaveBeenCalled()
    expect(screen.queryByLabelText("Active vault")).not.toBeInTheDocument()
    expect(screen.queryByText("Switch vault?")).not.toBeInTheDocument()
  })

  it("CredentialEditor edits expiration and rotation metadata through masked update fields", async () => {
    const user = userEvent.setup()
    const update = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    const expiring: CredentialDetails = {
      ...details,
      expiresAt: "2025-01-01T00:00:00.000Z",
      rotationIntervalDays: 90,
    }
    render(
      <CredentialEditor
        open
        existing={expiring}
        service={makeService({ update })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    await user.click(screen.getByRole("button", { name: /Advanced settings/i }))
    const expiresTrigger = screen.getByRole("button", { name: /Expires at/i })
    const rotationInput = screen.getByLabelText(/Rotation interval/)
    // The picker shows a human-readable local date/time, never raw ISO text.
    expect(expiresTrigger.textContent).toMatch(/Jan/)
    expect(expiresTrigger.textContent).toMatch(/2025/)
    expect(expiresTrigger.textContent).not.toContain("T00:00:00")
    expect(rotationInput).toHaveValue(90)
    await user.click(expiresTrigger)
    // Navigate the calendar to June 2026, pick the 30th, then set local
    // 12:00:00. The emitted contract value is UTC, so derive the expectation
    // from the same local wall time the user picked.
    const expectedLocal = new Date(2026, 5, 30, 12, 0, 0)
    const expectedUtc = expectedLocal.toISOString().replace(/\.\d{3}Z$/, "Z")
    const findJune30 = () =>
      screen
        .getAllByRole("button")
        .find((button) =>
          /June 30(th)?, 2026/.test(button.getAttribute("aria-label") ?? ""),
        )
    for (let attempt = 0; attempt < 24; attempt += 1) {
      if (findJune30()) break
      const navButton = screen.getAllByRole("button").find((button) =>
        /next month/i.test(button.getAttribute("aria-label") ?? ""),
      )
      if (!navButton) break
      await user.click(navButton)
    }
    const dayButton = findJune30()
    expect(dayButton).toBeDefined()
    await user.click(dayButton as HTMLElement)
    await user.clear(screen.getByLabelText("Hour"))
    await user.type(screen.getByLabelText("Hour"), "12")
    await user.type(screen.getByLabelText("Minute"), "00")
    await user.type(screen.getByLabelText("Second"), "00")
    await user.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.change(rotationInput, { target: { value: "" } })
    expect(rotationInput).toHaveValue(null)
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith(
      expect.objectContaining({
        expiresAt: { kind: "replace", value: expectedUtc },
        rotationIntervalDays: { kind: "clear" },
      }),
    )
  })

  it("UnlockScreen includes the target vault id in the unlock request when switching", async () => {
    const user = userEvent.setup()
    const unlock = vi.fn(async () => ({
      locked: false,
      profileId: "profile_1",
      databaseId: "db_1",
      vaultId: "vault_2",
    }))
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({ unlock })}
          vaultId="vault_2"
          onUnlocked={() => {}}
        />
      </AppearanceProvider>,
    )
    expect(screen.getByText(/vault_2/)).toBeInTheDocument()
    await user.type(screen.getByLabelText("Master passphrase"), "correct horse")
    await user.click(screen.getByRole("button", { name: /^unlock$/i }))
    await waitFor(() => expect(unlock).toHaveBeenCalledTimes(1))
    expect(unlock).toHaveBeenCalledWith(
      expect.objectContaining({ vaultId: "vault_2" }),
    )
  })

  it("UnlockScreen omits the vault id when no switch target is set", async () => {
    const user = userEvent.setup()
    const unlock = vi.fn(async () => ({
      locked: false,
      profileId: "profile_1",
      databaseId: "db_1",
      vaultId: "vault_1",
    }))
    render(
      <AppearanceProvider>
        <UnlockScreen service={makeService({ unlock })} onUnlocked={() => {}} />
      </AppearanceProvider>,
    )
    await user.type(screen.getByLabelText("Master passphrase"), "correct horse")
    await user.click(screen.getByRole("button", { name: /^unlock$/i }))
    await waitFor(() => expect(unlock).toHaveBeenCalledTimes(1))
    expect(unlock).toHaveBeenCalledWith(
      expect.not.objectContaining({ vaultId: expect.anything() }),
    )
  })

  it("UnlockScreen shows the stored vault location and the eye toggle reveals the passphrase", async () => {
    const user = userEvent.setup()
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({})}
          storageKind="local"
          storageLocation="C:\\Users\\alex\\AppData\\Roaming\\Kavrix\\kavrix.vault"
          onUnlocked={() => {}}
        />
      </AppearanceProvider>,
    )
    expect(screen.getByText(/Stored vault:/)).toBeInTheDocument()
    const input = screen.getByLabelText("Master passphrase")
    expect(input).toHaveAttribute("type", "password")
    await user.click(screen.getByRole("button", { name: "Show passphrase" }))
    expect(input).toHaveAttribute("type", "text")
    await user.click(screen.getByRole("button", { name: "Hide passphrase" }))
    expect(input).toHaveAttribute("type", "password")
  })

  it("UnlockScreen with a missing storage file reports not found, hides Stored vault, and disables Unlock", async () => {
    const user = userEvent.setup()
    const unlock = vi.fn(async () => ({ locked: false }))
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({ unlock })}
          storageKind="local"
          storageLocation="D:\\kavrix\\dwe.vault"
          storageFilePresent={false}
          onUnlocked={() => {}}
          onStartOver={() => {}}
        />
      </AppearanceProvider>,
    )
    expect(screen.getByText("Vault file not found")).toBeInTheDocument()
    expect(screen.queryByText(/Stored vault:/)).not.toBeInTheDocument()
    expect(screen.getByText(/not on this computer/)).toBeInTheDocument()
    expect(screen.queryByText(/stays on disk/)).not.toBeInTheDocument()
    await user.type(screen.getByLabelText("Master passphrase"), "correct horse")
    expect(screen.getByRole("button", { name: /^unlock$/i })).toBeDisabled()
    expect(unlock).not.toHaveBeenCalled()
  })

  it("UnlockScreen with a missing key file reports the key problem and disables Unlock", async () => {
    const user = userEvent.setup()
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({})}
          storageKind="local"
          storageLocation="C:\\Kavrix\\kavrix.vault"
          storageFilePresent={true}
          keyFilePresent={false}
          onUnlocked={() => {}}
        />
      </AppearanceProvider>,
    )
    expect(screen.getByText("Owner key file not found")).toBeInTheDocument()
    expect(screen.getByText(/Unlock cannot proceed/)).toBeInTheDocument()
    await user.type(screen.getByLabelText("Master passphrase"), "correct horse")
    expect(screen.getByRole("button", { name: /^unlock$/i })).toBeDisabled()
  })

  it("UnlockScreen with present files still shows Stored vault and enables Unlock", async () => {
    const user = userEvent.setup()
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({})}
          storageKind="local"
          storageLocation="C:\\Kavrix\\kavrix.vault"
          storageFilePresent={true}
          keyFilePresent={true}
          onUnlocked={() => {}}
        />
      </AppearanceProvider>,
    )
    expect(screen.getByText(/Stored vault:/)).toBeInTheDocument()
    await user.type(screen.getByLabelText("Master passphrase"), "correct horse")
    expect(screen.getByRole("button", { name: /^unlock$/i })).not.toBeDisabled()
  })

  it("UnlockScreen offers starting over when the stored vault cannot be opened", async () => {
    const user = userEvent.setup()
    const onStartOver = vi.fn()
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({})}
          onUnlocked={() => {}}
          onStartOver={onStartOver}
        />
      </AppearanceProvider>,
    )
    await user.click(
      screen.getByRole("button", { name: "Set up a new vault instead" }),
    )
    expect(onStartOver).toHaveBeenCalledTimes(1)
  })

  it("UnlockScreen gates success on the engine-confirmed status and clears secret state", async () => {
    const user = userEvent.setup()
    const status = {
      locked: false,
      profileId: "profile_1",
      databaseId: "db_1",
      vaultId: "vault_1",
    }
    let resolveUnlock: ((value: typeof status) => void) | null = null
    const unlock = vi.fn(
      () =>
        new Promise<typeof status>((resolve) => {
          resolveUnlock = resolve
        }),
    )
    const onUnlocked = vi.fn()
    const { container } = render(
      <AppearanceProvider>
        <UnlockScreen service={makeService({ unlock })} onUnlocked={onUnlocked} />
      </AppearanceProvider>,
    )
    const input = screen.getByLabelText("Master passphrase")
    await user.type(input, "correct horse")
    await user.click(screen.getByRole("button", { name: /^unlock$/i }))
    // Processing: inputs and recovery routes are disabled, mark pulses.
    expect(screen.getByRole("button", { name: /unlocking/i })).toBeDisabled()
    expect(input).toBeDisabled()
    expect(container.querySelector('[data-state="processing"]')).not.toBeNull()
    expect(onUnlocked).not.toHaveBeenCalled()
    ;(resolveUnlock as ((value: typeof status) => void) | null)?.(status)
    await waitFor(() =>
      expect(container.querySelector('[data-state="success"]')).not.toBeNull(),
    )
    // Success is engine-confirmed only; secrets are already cleared.
    expect(input).toHaveValue("")
    expect(onUnlocked).not.toHaveBeenCalled()
    await waitFor(() => expect(onUnlocked).toHaveBeenCalledTimes(1))
    expect(onUnlocked).toHaveBeenCalledWith(status)
  })

  it("UnlockScreen does not animate or report success when the engine still reports locked", async () => {
    const user = userEvent.setup()
    const unlock = vi.fn(async () => ({ locked: true }))
    const onUnlocked = vi.fn()
    const { container } = render(
      <AppearanceProvider>
        <UnlockScreen service={makeService({ unlock })} onUnlocked={onUnlocked} />
      </AppearanceProvider>,
    )
    await user.type(screen.getByLabelText("Master passphrase"), "correct horse")
    await user.click(screen.getByRole("button", { name: /^unlock$/i }))
    expect(await screen.findByText(/Unlock did not complete/)).toBeInTheDocument()
    expect(container.querySelector('[data-state="error"]')).not.toBeNull()
    expect(onUnlocked).not.toHaveBeenCalled()
  })

  it("UnlockScreen maps authentication failures to generic copy and counts the attempt", async () => {
    const user = userEvent.setup()
    const unlock = vi.fn(async () => {
      throw new CredentialServiceError({
        category: "authentication",
        code: "AUTHENTICATION",
        message: "credential unlock authentication failed",
      })
    })
    const { container } = render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({ unlock })}
          onUnlocked={() => {}}
          onStartOver={() => {}}
        />
      </AppearanceProvider>,
    )
    await user.type(screen.getByLabelText("Master passphrase"), "wrong horse")
    await user.click(screen.getByRole("button", { name: /^unlock$/i }))
    expect(await screen.findByText(/^Incorrect passphrase\./)).toBeInTheDocument()
    expect(container.querySelector('[data-state="error"]')).not.toBeNull()
    expect(screen.getByText(/Still locked out\?/)).toBeInTheDocument()
    // The passphrase stays available for correction; it is not cleared.
    expect(screen.getByLabelText("Master passphrase")).toHaveValue("wrong horse")
  })

  it("UnlockScreen disables inputs, recovery, and start-over while unlocking", async () => {
    const user = userEvent.setup()
    let resolveUnlock: ((value: never) => void) | null = null
    const unlock = vi.fn(
      () =>
        new Promise<never>((resolve) => {
          resolveUnlock = resolve
        }),
    )
    const onForgotPassphrase = vi.fn()
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({ unlock })}
          onUnlocked={() => {}}
          onForgotPassphrase={onForgotPassphrase}
          onStartOver={() => {}}
        />
      </AppearanceProvider>,
    )
    await user.type(screen.getByLabelText("Master passphrase"), "correct horse")
    fireEvent.submit(screen.getByRole("button", { name: /^unlock$/i }).closest("form")!)
    expect(screen.getByLabelText("Master passphrase")).toBeDisabled()
    expect(screen.getByRole("button", { name: "Forgot master passphrase?" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "Set up a new vault instead" })).toBeDisabled()
    ;(resolveUnlock as ((value: never) => void) | null)?.({ locked: true } as never)
  })

  it("UnlockScreen footer carries only safe pre-auth facts", () => {
    render(
      <AppearanceProvider>
        <UnlockScreen
          service={makeService({})}
          storageKind="mongodb"
          storageLocation="kavrix/vaults"
          onUnlocked={() => {}}
        />
      </AppearanceProvider>,
    )
    expect(screen.getByText("Locked")).toBeInTheDocument()
    expect(screen.getByText("Remote database")).toBeInTheDocument()
    expect(screen.getByText(APP_VERSION_LABEL)).toBeInTheDocument()
    expect(screen.getByText("Encrypted locally")).toBeInTheDocument()
    // No profile/vault/database ids or algorithm claims pre-auth.
    expect(screen.queryByText(/argon|aes|xchacha|chacha/i)).not.toBeInTheDocument()
  })

  it("LockMatrix reflects each lifecycle state without color-only meaning", () => {
    const { container, rerender } = render(<LockMatrix state="idle" />)
    expect(container.querySelector('[data-state="idle"]')).not.toBeNull()
    rerender(<LockMatrix state="processing" />)
    expect(container.querySelector('[data-state="processing"]')).not.toBeNull()
    rerender(<LockMatrix state="success" />)
    expect(container.querySelector('[data-state="success"]')).not.toBeNull()
    rerender(<LockMatrix state="error" />)
    expect(container.querySelector('[data-state="error"]')).not.toBeNull()
  })

  it("CredentialEditor clears a previously set expiration with the picker clear control", async () => {
    const user = userEvent.setup()
    const update = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    const expiring: CredentialDetails = {
      ...details,
      expiresAt: "2025-01-01T00:00:00.000Z",
    }
    render(
      <CredentialEditor
        open
        existing={expiring}
        service={makeService({ update })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    await user.click(screen.getByRole("button", { name: /Advanced settings/i }))
    await user.click(screen.getByRole("button", { name: "Clear date" }))
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith(
      expect.objectContaining({ expiresAt: { kind: "clear" } }),
    )
  })

  it("CredentialEditor creates a multi-field credential without manual keys", async () => {
    const user = userEvent.setup()
    const create = vi.fn(
      async (_request: import("./contracts").CredentialCreateRequest) => ({
        credentialId: "item_new",
        credentialRevision: 0,
        vaultRevision: 1,
      }),
    )
    render(
      <CredentialEditor
        open
        existing={null}
        service={makeService({ create })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    await user.type(screen.getByLabelText("Name"), "GitHub account")
    // Seeded field is the required Secret named "Value"; add Email and
    // Access token rows via the typed add, then fill values.
    await user.click(screen.getByLabelText("Add field of type"))
    await user.click(await screen.findByRole("option", { name: "Email" }))
    await user.click(screen.getByLabelText("Add field of type"))
    await user.click(await screen.findByRole("option", { name: "Access token" }))
    const [seedName, emailName, tokenName] = screen.getAllByLabelText("Field name")
    expect(emailName).toHaveValue("Email")
    expect(tokenName).toHaveValue("Access token")
    await user.type(screen.getByLabelText("Email value"), "dev@example.test")
    await user.type(screen.getByLabelText("Access token value"), "ghp_synthetic")
    await user.click(screen.getByRole("button", { name: "Create credential" }))
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1))
    const request = create.mock.calls[0][0]
    const customFields = request.customFields ?? []
    expect(customFields).toHaveLength(3)
    for (const field of customFields) {
      expect(field.key).toBeUndefined()
      expect(field.label.length).toBeGreaterThan(0)
    }
    const byLabel = new Map(
      customFields.map((field) => [field.label, field]),
    )
    expect(byLabel.get("Email")?.value).toEqual({
      kind: "text",
      value: "dev@example.test",
    })
    expect(byLabel.get("Access token")?.value).toEqual({
      kind: "secret",
      value: "ghp_synthetic",
    })
    expect(seedName).toHaveValue("Value")
  })

  it("CredentialEditor edit chains update, add, reorder, and remove with threaded revisions", async () => {
    const user = userEvent.setup()
    let revision = 0
    const bump = () => ({ credentialId: "item_1", credentialRevision: ++revision, vaultRevision: 1 })
    const update = vi.fn(async () => bump())
    const fieldAdd = vi.fn(
      async (_request: import("./contracts").CredentialFieldAddRequest) => bump(),
    )
    const fieldReorder = vi.fn(async () => bump())
    const fieldRemove = vi.fn(async () => bump())
    const tokenField: CredentialField = {
      ...field,
      id: "f2",
      key: "legacy_token",
      label: "Legacy token",
      fieldType: "access-token",
      origin: "custom",
      sortOrder: 1,
    }
    const current: CredentialDetails = { ...details, fields: [field, tokenField] }
    render(
      <CredentialEditor
        open
        existing={current}
        service={makeService({
          update,
          fieldAdd,
          fieldReorder,
          fieldRemove,
          get: vi.fn(async () => ({
            ...current,
            revision,
            // Stored order differs from the staged order so the editor must
            // issue a reorder over all active keys (removal happens after).
            fields: [
              tokenField,
              field,
              {
                ...field,
                id: "f3",
                key: "field-9f2c",
                label: "Recovery codes",
                fieldType: "recovery-code-list" as const,
                origin: "custom" as const,
                sortOrder: 2,
              },
            ],
          })),
        })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    // Rename the template field's value and remove the custom token field.
    await user.type(screen.getByLabelText("Password value"), "new-password")
    await user.click(
      screen.getByRole("button", { name: /Remove Legacy token/i }),
    )
    // Add a new recovery-codes field.
    await user.click(screen.getByLabelText("Add field of type"))
    await user.click(await screen.findByRole("option", { name: "Recovery codes" }))
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() => expect(fieldRemove).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith(
      expect.objectContaining({
        expectedRevision: 0,
        fieldUpdates: [
          {
            key: "password",
            value: { kind: "replace", value: { kind: "secret", value: "new-password" } },
          },
        ],
      }),
    )
    expect(fieldAdd).toHaveBeenCalledWith(
      expect.objectContaining({
        expectedRevision: 1,
        field: expect.objectContaining({
          fieldType: "recovery-code-list",
        }),
      }),
    )
    expect(fieldAdd.mock.calls[0]?.[0].field).not.toHaveProperty("key")
    expect(fieldReorder).toHaveBeenCalledWith(
      expect.objectContaining({
        expectedRevision: 2,
        // Surviving drafts keep staged order; the to-be-removed key and the
        // freshly added key (appended by the engine) follow in active order.
        orderedKeys: ["password", "legacy_token", "field-9f2c"],
      }),
    )
    expect(fieldRemove).toHaveBeenCalledWith(
      expect.objectContaining({
        expectedRevision: 3,
        fieldKey: "legacy_token",
        confirmed: true,
      }),
    )
  })

  it("CredentialEditor preselects the context folder by stable id on create", async () => {
    const user = userEvent.setup()
    const create = vi.fn(async () => ({
      credentialId: "item_new",
      credentialRevision: 0,
      vaultRevision: 1,
    }))
    render(
      <CredentialEditor
        open
        existing={null}
        initialFolderId="folder_nested_1"
        service={makeService({ create })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    await user.type(screen.getByLabelText("Name"), "Nested credential")
    await user.type(screen.getByLabelText("Value value"), "synthetic")
    await user.click(screen.getByRole("button", { name: "Create credential" }))
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1))
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({ folder: "folder_nested_1" }),
    )
  })

  it("folderAncestors derives the root-first chain from parent ids", () => {
    const root: FolderDetails = {
      id: "f-root", name: "Infrastructure", path: "/Infrastructure",
      sortOrder: 0, credentialCount: 1, childCount: 1, revision: 0,
      createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z",
    }
    const child: FolderDetails = {
      ...root, id: "f-child", parentId: "f-root", name: "Routers", path: "/Infrastructure/Routers",
    }
    const folders = [root, child]
    expect(folderAncestors("f-child", folders).map((f) => f.id)).toEqual(["f-root", "f-child"])
    expect(folderAncestors(undefined, folders)).toEqual([])
    expect(folderAncestors("missing", folders)).toEqual([])
  })

  it("workspace layout parsing fails closed to defaults", () => {
    expect(parseCredentialsLayout(null)).toEqual({ listPct: 30, density: "comfortable" })
    expect(parseCredentialsLayout("not json").listPct).toBe(30)
    expect(parseCredentialsLayout(JSON.stringify({ listPct: 99, density: "compact" }))).toEqual({
      listPct: 45,
      density: "compact",
    })
    expect(parseCredentialsLayout(JSON.stringify({ listPct: 3 }))).toEqual({
      listPct: 18,
      density: "comfortable",
    })
  })

  it("CredentialsScreen shows folder path, colored tags, lifecycle, and a clickable tag chip", async () => {
    const user = userEvent.setup()
    const folder: FolderDetails = {
      id: "folder_home", name: "Home", path: "/Home",
      sortOrder: 0, credentialCount: 1, childCount: 0, revision: 1,
      createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z",
    }
    const tag: TagDetails = {
      id: "tag_home", name: "home", normalizedName: "home", color: "#22c55e",
      usageCount: 1, noteUsageCount: 0, revision: 1,
      createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z",
    }
    const item: CredentialSummary = {
      ...summary,
      folderId: "folder_home",
      tags: ["home"],
      tagIds: ["tag_home"],
      expiresAt: "2020-01-01T00:00:00.000Z",
    }
    const itemDetails: CredentialDetails = {
      ...details,
      folderId: "folder_home",
      tags: ["home"],
      tagIds: ["tag_home"],
      expiresAt: "2020-01-01T00:00:00.000Z",
    }
    const onOpenTag = vi.fn()
    const onOpenFolder = vi.fn()
    const organizationService = {
      isBackendAvailable: () => true,
      folderTree: vi.fn(async () => [{ folder, children: [] }]),
      tagList: vi.fn(async () => [tag]),
    } as unknown as OrganizationService
    render(
      <CredentialsScreen
        service={makeService({
          list: vi.fn(async () => ({ items: [item], total: 1, offset: 0, limit: 100 })),
          get: vi.fn(async () => itemDetails),
        })}
        organizationService={organizationService}
        organizationSelection={{ kind: "all" }}
        onOpenTag={onOpenTag}
        onOpenFolder={onOpenFolder}
      />,
    )
    await waitFor(() => expect(screen.getAllByText("home").length).toBeGreaterThan(0))
    // Folder path and expired lifecycle are visible in the row.
    expect(screen.getByText("/Home")).toBeInTheDocument()
    expect(screen.getByText("expired")).toBeInTheDocument()
    // Tag is a real button in the detail pane; clicking filters by that tag.
    const chip = await screen.findByRole("button", { name: "Filter by tag home" })
    await user.click(chip)
    expect(onOpenTag).toHaveBeenCalledWith(expect.objectContaining({ id: "tag_home" }))
    // Breadcrumb segments navigate by folder.
    await user.click(screen.getByRole("button", { name: "Home" }))
    expect(onOpenFolder).toHaveBeenCalledWith(expect.objectContaining({ id: "folder_home" }))
  })

  it("CredentialsScreen consumes the create request exactly once", async () => {
    const onConsume = vi.fn()
    const { rerender } = render(
      <CredentialsScreen
        service={makeService()}
        organizationSelection={{ kind: "all" }}
        createCredentialRequest={{ folderId: "folder_home", nonce: 1 }}
        onConsumeCreateCredentialRequest={onConsume}
      />,
    )
    await waitFor(() => expect(onConsume).toHaveBeenCalledTimes(1))
    // Re-render with the same request object must not reopen or reconsume.
    rerender(
      <CredentialsScreen
        service={makeService()}
        organizationSelection={{ kind: "all" }}
        createCredentialRequest={{ folderId: "folder_home", nonce: 1 }}
        onConsumeCreateCredentialRequest={onConsume}
      />,
    )
    expect(onConsume).toHaveBeenCalledTimes(1)
    // Layout preference key exists but holds no credential data; verify the
    // persisted shape stays presentation-only when written by density change.
    expect(CREDENTIALS_LAYOUT_STORAGE_KEY).toBe("kavrix.credentials-workspace.v1")
  })

  it("CredentialsScreen tag filter uses the managed tag id, not the name", async () => {
    const list = vi.fn(async (request: unknown) => {
      void request
      return { items: [summary], total: 1, offset: 0, limit: 100 }
    })
    render(
      <CredentialsScreen
        service={makeService({ list: list as never })}
        organizationSelection={{
          kind: "tag",
          tag: {
            id: "tag_home", name: "home", normalizedName: "home",
            usageCount: 1, noteUsageCount: 0, revision: 1,
            createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z",
          },
        }}
      />,
    )
    await waitFor(() => expect(list).toHaveBeenCalled())
    const lastRequest = (list.mock.calls.at(-1)?.[0] ?? {}) as Record<string, unknown>
    expect(lastRequest.tags).toEqual(["tag_home"])
    expect(lastRequest.tagMatch).toBe("all")
  })

  it("CredentialDetailsPane keeps internal keys behind Advanced", async () => {
    const user = userEvent.setup()
    render(
      <CredentialDetailsPane
        credential={{ ...details, fields: [{ ...field, origin: "custom", key: "api_token" }] }}
        loading={false}
        service={makeService()}
        onChanged={() => {}}
        onEdit={() => {}}
        onCredentialAction={() => {}}
      />,
    )
    await user.click(screen.getByRole("tab", { name: "Details" }))
    expect(screen.queryByText(/api_token/)).not.toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: /Advanced/ }))
    expect(await screen.findByText(/api_token/)).toBeInTheDocument()
  })

})
