import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type { ImportPreview, ProjectsService } from "../service"
import { ImportEnvironmentDialog } from "./ImportEnvironmentDialog"

const preview: ImportPreview = {
  valid: true,
  errors: [],
  total: 3,
  newCount: 2,
  existingCount: 1,
  conflictCount: 1,
  variables: [
    { name: "DATABASE_URL", action: "conflict", conflict: true, sensitive: true, empty: false },
    { name: "NEW_SETTING", action: "add", conflict: false, sensitive: true, empty: false },
    { name: "EXTRA_FLAG", action: "add", conflict: false, sensitive: true, empty: true },
  ],
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    isBackendAvailable: () => true,
    importPreview: vi.fn(async () => preview),
    importEnvironmentSelected: vi.fn(async () => ({
      projectId: "project_1",
      environmentId: "env_1",
      environmentRevision: 4,
      vaultRevision: 5,
      added: 2,
      updated: 0,
      skipped: 0,
    })),
    ...overrides,
  } as unknown as ProjectsService
}

function renderImport(service: ProjectsService, onImported = vi.fn()) {
  return render(
    <ImportEnvironmentDialog
      open
      project="Backend"
      environment="dev"
      service={service}
      onOpenChange={vi.fn()}
      onImported={onImported}
    />,
  )
}

async function openReview(user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement) {
  await user.type(within(dialog).getByLabelText(".env content"), "NEW_SETTING=x\nEXTRA_FLAG=y")
  await user.click(within(dialog).getByRole("button", { name: "Preview" }))
  return within(dialog).findByText("2 of 3 selected")
}

describe("ImportEnvironmentDialog selective import", () => {
  it("preselects only new rows and imports exactly the selection", async () => {
    const user = userEvent.setup()
    const onImported = vi.fn()
    const service = makeService()
    renderImport(service, onImported)
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await openReview(user, dialog)

    // New rows preselected; the conflict row is not.
    expect(within(dialog).getByRole("checkbox", { name: "Import NEW_SETTING" })).toHaveAttribute(
      "aria-checked",
      "true",
    )
    expect(within(dialog).getByRole("checkbox", { name: "Import DATABASE_URL" })).toHaveAttribute(
      "aria-checked",
      "false",
    )

    await user.click(within(dialog).getByRole("button", { name: "Import 2 selected variables" }))
    await waitFor(() =>
      expect(service.importEnvironmentSelected).toHaveBeenCalledWith(
        "Backend",
        "dev",
        "NEW_SETTING=x\nEXTRA_FLAG=y",
        ["NEW_SETTING", "EXTRA_FLAG"],
        "skip",
      ),
    )
    expect(await within(dialog).findByText("Import complete")).toBeInTheDocument()
    expect(onImported).toHaveBeenCalledOnce()
  })

  it("describes the selected-conflict rule and blocks an empty selection", async () => {
    const user = userEvent.setup()
    const service = makeService()
    renderImport(service)
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await openReview(user, dialog)

    await user.click(within(dialog).getByRole("checkbox", { name: "Import DATABASE_URL" }))
    expect(await within(dialog).findByText(/1 selected conflict/)).toBeInTheDocument()
    expect(within(dialog).getByText(/will be skipped/)).toBeInTheDocument()

    await user.click(within(dialog).getByRole("button", { name: "Clear selection" }))
    expect(
      within(dialog).getByRole("button", { name: /Import/ }),
    ).toBeDisabled()
    expect(service.importEnvironmentSelected).not.toHaveBeenCalled()
  })

  it("selects new rows only on request after all rows were chosen", async () => {
    const user = userEvent.setup()
    renderImport(makeService())
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await openReview(user, dialog)

    await user.click(within(dialog).getByRole("checkbox", { name: "Import DATABASE_URL" }))
    expect(within(dialog).getByText(/3 of 3 selected/)).toBeInTheDocument()

    await user.click(within(dialog).getByRole("button", { name: "Select new only" }))
    expect(within(dialog).getByText("2 of 3 selected")).toBeInTheDocument()
    expect(within(dialog).getByRole("checkbox", { name: "Import DATABASE_URL" })).toHaveAttribute(
      "aria-checked",
      "false",
    )
  })

  it("never renders imported values in the review table", async () => {
    const user = userEvent.setup()
    renderImport(makeService())
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await openReview(user, dialog)
    // Values stay masked: the row shows a lock + bullets, never the text.
    expect(within(dialog).getAllByText("••••••••")).toHaveLength(2)
    expect(within(dialog).getByText("Empty value")).toBeInTheDocument()
    expect(within(dialog).queryByText(/NEW_SETTING=x/)).not.toBeInTheDocument()
    expect(within(dialog).queryByText("Replace")).not.toBeInTheDocument()
  })

  it("shows proposed operations for the chosen strategy", async () => {
    const user = userEvent.setup()
    renderImport(makeService())
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await openReview(user, dialog)

    // New rows propose Add; unselected conflict proposes nothing.
    expect(within(dialog).getAllByText("Add")).toHaveLength(2)
    expect(within(dialog).getByText("Not imported")).toBeInTheDocument()

    await user.click(within(dialog).getByRole("checkbox", { name: "Import DATABASE_URL" }))
    expect(within(dialog).getByText("Skip")).toBeInTheDocument()
  })

  it("blocks import when the strategy would reject a selected conflict", async () => {
    const user = userEvent.setup()
    renderImport(makeService())
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await openReview(user, dialog)

    await user.click(within(dialog).getByLabelText("Selected conflicts"))
    await user.click(await screen.findByRole("option", { name: "Reject the import" }))
    await user.click(within(dialog).getByRole("checkbox", { name: "Import DATABASE_URL" }))
    expect(await within(dialog).findByText(/reject strategy aborts/)).toBeInTheDocument()
    expect(
      within(dialog).getByRole("button", { name: /Import 3 selected variables/ }),
    ).toBeDisabled()
  })

  it("revalidates the preview before applying and refuses a stale review", async () => {
    const user = userEvent.setup()
    const changed: ImportPreview = {
      ...preview,
      variables: preview.variables.map((variable) =>
        variable.name === "NEW_SETTING" ? { ...variable, conflict: true } : variable,
      ),
    }
    const importPreview = vi
      .fn<ProjectsService["importPreview"]>()
      .mockResolvedValueOnce(preview)
      .mockResolvedValueOnce(changed)
    const service = makeService({ importPreview })
    renderImport(service)
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await openReview(user, dialog)

    await user.click(within(dialog).getByRole("button", { name: "Import 2 selected variables" }))
    expect(
      await within(dialog).findByText(/preview changed since you reviewed it/),
    ).toBeInTheDocument()
    expect(service.importEnvironmentSelected).not.toHaveBeenCalled()
  })

  it("renders line-numbered engine errors and disables import for an invalid file", async () => {
    const user = userEvent.setup()
    const invalid: ImportPreview = {
      valid: false,
      errors: ["line 3: unsupported interpolation", "line 7: malformed assignment"],
      total: 0,
      newCount: 0,
      existingCount: 0,
      conflictCount: 0,
      variables: [],
    }
    renderImport(makeService({ importPreview: vi.fn(async () => invalid) }))
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await user.type(within(dialog).getByLabelText(".env content"), "A=${B}")
    await user.click(within(dialog).getByRole("button", { name: "Preview" }))

    expect(await within(dialog).findByText("Line 3")).toBeInTheDocument()
    expect(within(dialog).getByText("Line 7")).toBeInTheDocument()
    expect(within(dialog).getByText("unsupported interpolation")).toBeInTheDocument()
    expect(within(dialog).getByRole("button", { name: /Import 0 selected/ })).toBeDisabled()
  })

  it("accepts a dropped .env file as text and shows its name and size", async () => {
    renderImport(makeService())
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })

    const file = new File(["NEW_SETTING=x\n"], ".env.local", { type: "text/plain" })
    // Drop targets the editor; the event bubbles to the drop-zone container.
    fireEvent.drop(within(dialog).getByLabelText(".env content"), {
      dataTransfer: { files: [file] },
    })

    expect(await within(dialog).findByText(/\.env\.local · 14 B/)).toBeInTheDocument()
    expect(within(dialog).getByLabelText(".env content")).toHaveValue("NEW_SETTING=x\n")
  })

  it("shows empty imported values as metadata without exposing content", async () => {
    const user = userEvent.setup()
    renderImport(makeService())
    const dialog = await screen.findByRole("dialog", { name: /Import \.env into dev/ })
    await user.type(within(dialog).getByLabelText(".env content"), "EXTRA_FLAG=")
    await user.click(within(dialog).getByRole("button", { name: "Preview" }))
    expect(
      await within(dialog).findByText((_, element) => element?.textContent === "1 empty"),
    ).toBeInTheDocument()
    expect(within(dialog).getByText("Empty value")).toBeInTheDocument()
    expect(within(dialog).queryByText("secret")).not.toBeInTheDocument()
  })
})
