import { useState } from "react"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, describe, expect, it, vi } from "vitest"

import { CredentialServiceError, type CredentialService } from "./service"
import type {
  CredentialDetails,
  CredentialField,
  CredentialSummary,
  CredentialTemplateMetadata,
} from "./contracts"
import { CredentialsScreen } from "./screens/CredentialsScreen"
import { UnlockScreen } from "./screens/UnlockScreen"
import { CredentialTemplatesScreen } from "./screens/CredentialTemplatesScreen"
import { TemplatePicker } from "./components/TemplatePicker"
import { SensitiveValue } from "./components/SensitiveValue"
import { CredentialFieldRenderer } from "./components/CredentialFieldRenderer"
import { CredentialEditor } from "./components/CredentialEditor"
import { CredentialDetailsPane } from "./components/CredentialDetailsPane"
import { CredentialList } from "./components/CredentialList"
import { CustomFieldBuilder, createCustomFieldDraft, type CustomFieldDraft } from "./components/CustomFieldBuilder"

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
    templateList: vi.fn(async () => []),
    templateGet: vi.fn(),
    templateValidate: vi.fn(),
    templateCreate: vi.fn(async () => {}),
    templateUpdate: vi.fn(async () => {}),
    templateRemove: vi.fn(async () => {}),
    ...overrides,
  }
}

describe("credentials screens", () => {
  it("renders the master list and details pane", async () => {
    render(<CredentialsScreen service={makeService()} />)
    await waitFor(() => expect(screen.getByText("Router admin")).toBeInTheDocument())
    expect(screen.getByLabelText("Search credentials")).toBeInTheDocument()
  })

  it("TemplatePicker renders templates grouped by category", () => {
    const templates: CredentialTemplateMetadata[] = [
      {
        id: "login",
        displayName: "Login",
        description: "Web login",
        category: "web",
        schemaVersion: 1,
        requiredFields: [],
        optionalFields: [],
        customFieldsAllowed: true,
      },
    ]
    render(<TemplatePicker templates={templates} onSelect={() => {}} />)
    expect(screen.getByText("Login")).toBeInTheDocument()
    expect(screen.getByText("web")).toBeInTheDocument()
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
    expect(screen.getByText("No credentials")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "New credential" }))
    expect(onCreate).toHaveBeenCalledTimes(1)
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
    expect(screen.getByTitle("Reveal value")).toBeInTheDocument()
    expect(screen.getByTitle(/Copy to clipboard/)).toBeInTheDocument()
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
    await user.click(screen.getByTitle("Reveal value"))
    await user.click(screen.getByRole("button", { name: "Reveal value" }))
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
    await user.click(screen.getByTitle(/Copy to clipboard/))
    await user.click(screen.getByRole("button", { name: "Copy value" }))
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

  it("CredentialTemplatesScreen presents built-in templates as read-only instead of dead actions", async () => {
    const templateCreate = vi.fn()
    render(<CredentialTemplatesScreen service={makeService({ templateCreate })} />)
    expect(
      await screen.findByText(/Built-in templates are read-only in this engine/i),
    ).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "New template" })).not.toBeInTheDocument()
    expect(templateCreate).not.toHaveBeenCalled()
  })
  it("CredentialEditor edits sensitive values by explicit replacement without preloading plaintext", async () => {
    const user = userEvent.setup()
    const update = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    const templateGet = vi.fn(async () => ({
      id: "login",
      displayName: "Login",
      description: "Web login",
      category: "web",
      schemaVersion: 1,
      customFieldsAllowed: true,
      fields: [
        {
          key: "password",
          label: "Password",
          fieldType: "password" as const,
          required: true,
          sensitive: true,
          repeatable: false,
          copyable: true,
          copyPolicy: "confirm" as const,
          revealPolicy: "confirm" as const,
          sortOrder: 0,
          validation: { allowedSchemes: [] },
        },
      ],
    }))
    render(
      <CredentialEditor
        open
        templates={[]}
        existing={details}
        service={makeService({ update, templateGet })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    const input = await screen.findByLabelText("Password")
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
    const templateGet = vi.fn(async () => ({
      id: "login",
      displayName: "Login",
      description: "Web login",
      category: "web",
      schemaVersion: 1,
      customFieldsAllowed: true,
      fields: [
        {
          key: "password",
          label: "Password",
          fieldType: "password" as const,
          required: true,
          sensitive: true,
          repeatable: false,
          copyable: true,
          copyPolicy: "confirm" as const,
          revealPolicy: "confirm" as const,
          sortOrder: 0,
          validation: { allowedSchemes: [] },
        },
      ],
    }))
    render(
      <CredentialEditor
        open
        templates={[]}
        existing={details}
        service={makeService({ update, templateGet })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    await screen.findByLabelText("Password")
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
    // The stable machine key is always visible and is not editable.
    expect(screen.getByText("key: api_token")).toBeInTheDocument()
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

  it("CredentialDetailsPane protects template field labels with a disabled explained control", () => {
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
    const control = screen.getByRole("button", { name: /Edit label/ })
    expect(control).toBeDisabled()
    expect(control).toHaveAttribute(
      "title",
      expect.stringContaining("fixed by the built-in template schema"),
    )
  })

  it("CustomFieldBuilder forces inherently sensitive types to sensitive with an explanation", async () => {
    function Harness() {
      const [fields, setFields] = useState<CustomFieldDraft[]>([createCustomFieldDraft()])
      return <CustomFieldBuilder fields={fields} existingKeys={[]} onChange={setFields} />
    }
    render(<Harness />)
    const sensitiveControl = () => screen.getByRole("checkbox", { name: "Sensitive" })
    expect(sensitiveControl()).not.toBeChecked()
    expect(sensitiveControl()).not.toBeDisabled()
    fireEvent.change(screen.getByLabelText("Type"), { target: { value: "password" } })
    await waitFor(() => expect(sensitiveControl()).toBeChecked())
    expect(sensitiveControl()).toHaveAttribute("aria-disabled", "true")
    expect(screen.getByText(/inherently sensitive/)).toBeInTheDocument()
    // Switching back to a non-inherent type re-enables the control.
    fireEvent.change(screen.getByLabelText("Type"), { target: { value: "text" } })
    await waitFor(() => expect(sensitiveControl()).not.toHaveAttribute("aria-disabled", "true"))
    expect(screen.queryByText(/inherently sensitive/)).not.toBeInTheDocument()
  })

  it("CustomFieldBuilder clears the staged value input when the field type changes", async () => {
    const user = userEvent.setup()
    function Harness() {
      const [fields, setFields] = useState<CustomFieldDraft[]>([createCustomFieldDraft()])
      return <CustomFieldBuilder fields={fields} existingKeys={[]} onChange={setFields} />
    }
    render(<Harness />)
    const valueInput = screen.getByLabelText("Custom field value")
    await user.type(valueInput, "stale-typed-value")
    expect(valueInput).toHaveValue("stale-typed-value")
    fireEvent.change(screen.getByLabelText("Type"), { target: { value: "environment-map" } })
    await waitFor(() => {
      const remounted = screen.getByLabelText("Custom field value")
      expect(remounted).toHaveValue("")
    })
  })

  it("CustomFieldBuilder keeps typed values attached to their draft across reordering", async () => {
    const user = userEvent.setup()
    function Harness() {
      const [fields, setFields] = useState<CustomFieldDraft[]>(() => {
        const first = { ...createCustomFieldDraft(), key: "first", label: "First" }
        const second = { ...createCustomFieldDraft(), key: "second", label: "Second" }
        return [first, second]
      })
      return <CustomFieldBuilder fields={fields} existingKeys={[]} onChange={setFields} />
    }
    render(<Harness />)
    await user.type(screen.getByLabelText("First value"), "alpha")
    await user.type(screen.getByLabelText("Second value"), "beta")
    await user.click(screen.getAllByTitle("Move down")[0])
    expect(screen.getByLabelText("First value")).toHaveValue("alpha")
    expect(screen.getByLabelText("Second value")).toHaveValue("beta")
  })

  it("CredentialsScreen never offers other vaults as directly usable and routes switching through re-unlock confirmation", async () => {
    const user = userEvent.setup()
    const onVaultSwitch = vi.fn()
    const list = vi.fn(async () => ({ items: [summary], total: 1, offset: 0, limit: 100 }))
    const vaults = vi.fn(async () => [
      { id: "vault_1", databaseId: "db", createdAt: "2024-01-01T00:00:00.000Z" },
      { id: "vault_2", databaseId: "db", createdAt: "2024-01-01T00:00:00.000Z" },
    ])
    render(
      <CredentialsScreen
        service={makeService({ list, vaults })}
        activeVaultId="vault_1"
        onVaultSwitch={onVaultSwitch}
      />,
    )
    await waitFor(() => expect(screen.getByText("Router admin")).toBeInTheDocument())
    // The list request never carries a user-chosen vault filter.
    expect(list).toHaveBeenCalledWith(expect.not.objectContaining({ vaultId: expect.anything() }))
    const selector = screen.getByLabelText("Active vault")
    expect(selector).toHaveValue("vault_1")
    await waitFor(() =>
      expect(screen.getByText(/vault_2 — re-unlock to switch/)).toBeInTheDocument(),
    )
    fireEvent.change(selector, { target: { value: "vault_2" } })
    // No switch happens before explicit confirmation.
    expect(onVaultSwitch).not.toHaveBeenCalled()
    expect(await screen.findByText("Switch vault?")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Lock and switch vault" }))
    expect(onVaultSwitch).toHaveBeenCalledWith("vault_2")
  })

  it("CredentialsScreen canceling the vault switch keeps the current vault without locking", async () => {
    const user = userEvent.setup()
    const onVaultSwitch = vi.fn()
    const vaults = vi.fn(async () => [
      { id: "vault_1", databaseId: "db", createdAt: "2024-01-01T00:00:00.000Z" },
      { id: "vault_2", databaseId: "db", createdAt: "2024-01-01T00:00:00.000Z" },
    ])
    render(
      <CredentialsScreen
        service={makeService({ vaults })}
        activeVaultId="vault_1"
        onVaultSwitch={onVaultSwitch}
      />,
    )
    await waitFor(() =>
      expect(screen.getByText(/vault_2 — re-unlock to switch/)).toBeInTheDocument(),
    )
    fireEvent.change(screen.getByLabelText("Active vault"), { target: { value: "vault_2" } })
    expect(await screen.findByText("Switch vault?")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Stay in this vault" }))
    expect(onVaultSwitch).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.queryByText("Switch vault?")).not.toBeInTheDocument())
  })

  it("CredentialEditor edits expiration and rotation metadata through masked update fields", async () => {
    const user = userEvent.setup()
    const update = vi.fn(async () => ({
      credentialId: "item_1",
      credentialRevision: 1,
      vaultRevision: 1,
    }))
    const templateGet = vi.fn(async () => ({
      id: "login",
      displayName: "Login",
      description: "Web login",
      category: "web",
      schemaVersion: 1,
      customFieldsAllowed: true,
      fields: [
        {
          key: "password",
          label: "Password",
          fieldType: "password" as const,
          required: true,
          sensitive: true,
          repeatable: false,
          copyable: true,
          copyPolicy: "confirm" as const,
          revealPolicy: "confirm" as const,
          sortOrder: 0,
          validation: { allowedSchemes: [] },
        },
      ],
    }))
    const expiring: CredentialDetails = {
      ...details,
      expiresAt: "2025-01-01T00:00:00.000Z",
      rotationIntervalDays: 90,
    }
    render(
      <CredentialEditor
        open
        templates={[]}
        existing={expiring}
        service={makeService({ update, templateGet })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    const expiresInput = screen.getByLabelText(/Expires at/)
    const rotationInput = screen.getByLabelText(/Rotation interval/)
    expect(expiresInput).toHaveValue("2025-01-01T00:00:00.000Z")
    expect(rotationInput).toHaveValue(90)
    fireEvent.change(expiresInput, { target: { value: "2026-06-30T12:00:00.000Z" } })
    fireEvent.change(rotationInput, { target: { value: "" } })
    expect(expiresInput).toHaveValue("2026-06-30T12:00:00.000Z")
    expect(rotationInput).toHaveValue(null)
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    expect(update).toHaveBeenCalledWith(
      expect.objectContaining({
        expiresAt: { kind: "replace", value: "2026-06-30T12:00:00.000Z" },
        rotationIntervalDays: { kind: "clear" },
      }),
    )
  })

  it("UnlockScreen includes the target vault id in the unlock request when switching", async () => {
    const user = userEvent.setup()
    const unlock = vi.fn(async () => ({ locked: false }))
    render(
      <UnlockScreen
        service={makeService({ unlock })}
        vaultId="vault_2"
        onUnlocked={() => {}}
      />,
    )
    expect(screen.getByText(/vault_2/)).toBeInTheDocument()
    await user.type(screen.getByLabelText(/passphrase/i), "correct horse")
    await user.click(screen.getByRole("button", { name: /unlock/i }))
    await waitFor(() => expect(unlock).toHaveBeenCalledTimes(1))
    expect(unlock).toHaveBeenCalledWith(
      expect.objectContaining({ vaultId: "vault_2" }),
    )
  })

  it("UnlockScreen omits the vault id when no switch target is set", async () => {
    const user = userEvent.setup()
    const unlock = vi.fn(async () => ({ locked: false }))
    render(<UnlockScreen service={makeService({ unlock })} onUnlocked={() => {}} />)
    await user.type(screen.getByLabelText(/passphrase/i), "correct horse")
    await user.click(screen.getByRole("button", { name: /unlock/i }))
    await waitFor(() => expect(unlock).toHaveBeenCalledTimes(1))
    expect(unlock).toHaveBeenCalledWith(
      expect.not.objectContaining({ vaultId: expect.anything() }),
    )
  })

  it("CredentialEditor rejects malformed expiration input locally while Rust remains authoritative", async () => {
    const user = userEvent.setup()
    const update = vi.fn()
    const templateGet = vi.fn(async () => ({
      id: "login",
      displayName: "Login",
      description: "Web login",
      category: "web",
      schemaVersion: 1,
      customFieldsAllowed: true,
      fields: [],
    }))
    render(
      <CredentialEditor
        open
        templates={[]}
        existing={details}
        service={makeService({ update, templateGet })}
        onClose={() => {}}
        onSaved={() => {}}
      />,
    )
    fireEvent.change(screen.getByLabelText(/Expires at/), {
      target: { value: "not-a-timestamp" },
    })
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    expect(await screen.findByText(/canonical timestamp shape/)).toBeInTheDocument()
    expect(update).not.toHaveBeenCalled()
  })

})
