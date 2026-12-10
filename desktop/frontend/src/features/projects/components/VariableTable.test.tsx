import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type { CredentialService } from "@/features/credentials/service"
import type { EnvironmentVariable, ValidationIssue } from "../service"
import { VariableTable } from "./VariableTable"

const NOW = "2026-01-01T00:00:00.000Z"

function variable(overrides: Partial<EnvironmentVariable> = {}): EnvironmentVariable {
  return {
    id: "var_1",
    name: "API_TOKEN",
    sourceKind: "direct",
    sensitive: true,
    required: false,
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
    empty: false,
    ...overrides,
  }
}

const referenceVariable: EnvironmentVariable = {
  ...variable(),
  id: "var_2",
  name: "DB_PASSWORD",
  sourceKind: "credentialReference",
  credentialId: "cred_prod_db",
  fieldKey: "password",
  required: true,
}

function renderTable(props: {
  variables?: EnvironmentVariable[]
  issues?: Map<string, ValidationIssue[]>
  onDuplicate?: (variable: EnvironmentVariable) => void
  credentialService?: CredentialService
  credentialNames?: Map<string, string>
  onOpenCredential?: (credentialId: string) => void
}) {
  return render(
    <VariableTable
      variables={props.variables ?? [variable(), referenceVariable]}
      issues={props.issues ?? new Map()}
      selected={new Set()}
      onSelectedChange={vi.fn()}
      onAdd={vi.fn()}
      onEdit={vi.fn()}
      onDuplicate={props.onDuplicate}
      onRemove={vi.fn()}
      onBulkRemove={vi.fn()}
      credentialService={props.credentialService}
      credentialNames={props.credentialNames}
      onOpenCredential={props.onOpenCredential}
    />,
  )
}

describe("VariableTable", () => {
  it("shows the referenced credential name and field, never a value", async () => {
    const credentialService = {
      isBackendAvailable: () => true,
      list: vi.fn(async () => ({
        items: [
          {
            id: "cred_prod_db",
            vaultId: "vault_1",
            name: "Production database",
            templateId: "database",
            tags: [],
            tagIds: [],
            createdAt: NOW,
            updatedAt: NOW,
            revision: 7,
          },
        ],
        total: 1,
        offset: 0,
        limit: 100,
      })),
    } as unknown as CredentialService
    renderTable({ credentialService })
    expect(await screen.findByText("Production database")).toBeInTheDocument()
    expect(screen.getByText("password")).toBeInTheDocument()
    expect(screen.queryByText(/secret-canary/)).not.toBeInTheDocument()
  })

  it("falls back to the stored id when the name cannot be resolved", async () => {
    renderTable({})
    expect(await screen.findByText("cred_prod_db")).toBeInTheDocument()
  })

  it("navigates to the referenced credential from the source cell", async () => {
    const user = userEvent.setup()
    const onOpenCredential = vi.fn()
    renderTable({
      credentialNames: new Map([["cred_prod_db", "Production database"]]),
      onOpenCredential,
    })
    // Exactly one navigation button (the reference row); the direct row has none.
    expect(screen.getAllByRole("button", { name: /Open credential/ })).toHaveLength(1)
    await user.click(
      screen.getByRole("button", { name: "Open credential Production database" }),
    )
    expect(onOpenCredential).toHaveBeenCalledWith("cred_prod_db")
  })

  it("offers Open credential in the row menu for references only", async () => {
    const user = userEvent.setup()
    const onOpenCredential = vi.fn()
    renderTable({ onOpenCredential })
    await user.click(screen.getByRole("button", { name: "Actions for DB_PASSWORD" }))
    await user.click(await screen.findByRole("menuitem", { name: "Open credential" }))
    expect(onOpenCredential).toHaveBeenCalledWith("cred_prod_db")
  })

  it("filters by source and required flag, then clears back to all rows", async () => {
    const user = userEvent.setup()
    renderTable({})
    await user.click(screen.getByRole("combobox", { name: "Filter by source" }))
    // The select opens; choose the references option.
    await user.click(await screen.findByRole("option", { name: "Credential references" }))
    expect(screen.queryByText("API_TOKEN")).not.toBeInTheDocument()
    expect(screen.getByText("DB_PASSWORD")).toBeInTheDocument()

    await user.type(screen.getByRole("textbox", { name: "Search variables" }), "zzz-no-match")
    expect(screen.getByText("No variables match the current filters")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Clear search and filters" }))
    expect(await screen.findByText("API_TOKEN")).toBeInTheDocument()
    expect(screen.getByText("DB_PASSWORD")).toBeInTheDocument()
  })

  it("sorts by name when the header is toggled", async () => {
    const user = userEvent.setup()
    renderTable({
      variables: [
        variable({ id: "a", name: "ZZLAST" }),
        variable({ id: "b", name: "AAFIRST" }),
      ],
    })
    const names = () =>
      screen
        .getAllByText(/^(AAFIRST|ZZLAST)$/)
        .map((element) => element.textContent)
    expect(names()).toEqual(["AAFIRST", "ZZLAST"])
    await user.click(screen.getByRole("button", { name: /Sort by Variable/ }))
    expect(names()).toEqual(["ZZLAST", "AAFIRST"])
  })

  it("offers duplicate from the row actions and hands over the variable", async () => {
    const user = userEvent.setup()
    const onDuplicate = vi.fn()
    renderTable({ onDuplicate })
    await user.click(screen.getByRole("button", { name: "Actions for API_TOKEN" }))
    await user.click(await screen.findByRole("menuitem", { name: /Duplicate/ }))
    await waitFor(() => expect(onDuplicate).toHaveBeenCalledOnce())
    expect(onDuplicate.mock.calls[0][0].name).toBe("API_TOKEN")
  })

  it("labels required-empty findings distinctly from broken references", () => {
    const issues = new Map<string, ValidationIssue[]>([
      [
        "API_TOKEN",
        [
          {
            variableName: "API_TOKEN",
            code: "required-empty",
            message: "required direct value is empty",
            severity: "error",
          },
        ],
      ],
    ])
    renderTable({ issues })
    expect(screen.getByText("required empty")).toBeInTheDocument()
  })
})
