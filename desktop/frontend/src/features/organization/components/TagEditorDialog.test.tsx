import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, describe, expect, it, vi } from "vitest"

import { TooltipProvider } from "@/components/ui/tooltip"
import type { OrganizationService, TagDetails } from "../contracts"
import { TagEditorDialog } from "./TagEditorDialog"
import { TagManagerDialog } from "./TagManagerDialog"

afterEach(cleanup)

function makeTag(overrides: Partial<TagDetails> = {}): TagDetails {
  return {
    id: "tag_1",
    name: "production",
    normalizedName: "production",
    usageCount: 3,
    noteUsageCount: 1,
    revision: 4,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    ...overrides,
  }
}

function makeService(overrides: Partial<OrganizationService> = {}): OrganizationService {
  return {
    isBackendAvailable: () => true,
    tagList: vi.fn(async () => [makeTag()]),
    tagCreate: vi.fn(async () => ({ tagId: "tag_new", tagRevision: 0, vaultRevision: 9, affectedCredentials: 0, affectedNotes: 0 })),
    tagUpdate: vi.fn(async () => ({ tagId: "tag_1", tagRevision: 5, vaultRevision: 9, affectedCredentials: 0, affectedNotes: 0 })),
    tagMerge: vi.fn(async () => ({ tagId: "tag_2", tagRevision: 2, vaultRevision: 9, affectedCredentials: 3, affectedNotes: 1 })),
    tagRemove: vi.fn(async () => ({ tagId: "tag_1", tagRevision: 4, vaultRevision: 9, affectedCredentials: 3, affectedNotes: 1 })),
    ...overrides,
  } as unknown as OrganizationService
}

function renderEditor(
  request: Parameters<typeof TagEditorDialog>[0]["request"],
  service: OrganizationService = makeService(),
  existing: TagDetails[] = [makeTag()],
) {
  const onClose = vi.fn()
  const onSaved = vi.fn()
  render(
    <TagEditorDialog request={request} existing={existing} service={service} onClose={onClose} onSaved={onSaved} />,
  )
  return { onClose, onSaved, service }
}

function renderManager(service: OrganizationService) {
  const onClose = vi.fn()
  const onChanged = vi.fn()
  render(
    <TooltipProvider>
      <TagManagerDialog open service={service} onClose={onClose} onChanged={onChanged} />
    </TooltipProvider>,
  )
  return { onClose, onChanged, service }
}

describe("TagEditorDialog", () => {
  it("creates a tag with a chosen color and shows a live preview", async () => {
    const user = userEvent.setup()
    const { service, onSaved } = renderEditor({ mode: "create" }, makeService(), [])
    await user.type(screen.getByLabelText("Tag name"), "staging")
    fireEvent.click(screen.getByRole("radio", { name: "Blue" }))
    expect(screen.getByText("staging")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Create tag" }))
    await waitFor(() =>
      expect(service.tagCreate).toHaveBeenCalledWith({ name: "staging", color: "#3b82f6" }),
    )
    expect(onSaved).toHaveBeenCalled()
  })

  it("creates without a color by omitting the field", async () => {
    const user = userEvent.setup()
    const { service } = renderEditor({ mode: "create" }, makeService(), [])
    await user.type(screen.getByLabelText("Tag name"), "staging")
    await user.click(screen.getByRole("button", { name: "Create tag" }))
    await waitFor(() => expect(service.tagCreate).toHaveBeenCalledWith({ name: "staging" }))
  })

  it("blocks a case-insensitive duplicate before any request", async () => {
    const user = userEvent.setup()
    const { service } = renderEditor({ mode: "create" })
    await user.type(screen.getByLabelText("Tag name"), "Production")
    expect(screen.getByText(/already exists/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Create tag" })).toBeDisabled()
    expect(service.tagCreate).not.toHaveBeenCalled()
  })

  it("blocks surrounding whitespace and overlong names", async () => {
    renderEditor({ mode: "create" }, makeService(), [])
    const input = screen.getByLabelText("Tag name")
    fireEvent.change(input, { target: { value: " staging " } })
    expect(screen.getByText(/leading and trailing spaces/)).toBeInTheDocument()
    fireEvent.change(input, { target: { value: "x".repeat(65) } })
    expect(screen.getByText(/at most 64 bytes/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Create tag" })).toBeDisabled()
  })

  it("edits name and color by id with only changed fields", async () => {
    const user = userEvent.setup()
    const { service } = renderEditor({ mode: "edit", tag: makeTag() })
    expect(screen.getByLabelText("Tag name")).toHaveValue("production")
    // Unchanged edit cannot submit (no revision bump).
    expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled()
    const input = screen.getByLabelText("Tag name")
    await user.clear(input)
    await user.type(input, "live")
    fireEvent.click(screen.getByRole("radio", { name: "Green" }))
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() =>
      expect(service.tagUpdate).toHaveBeenCalledWith({
        reference: "tag_1",
        expectedRevision: 4,
        name: "live",
        color: "#22c55e",
      }),
    )
  })

  it("clears the color explicitly on edit", async () => {
    const user = userEvent.setup()
    const { service } = renderEditor(
      { mode: "edit", tag: makeTag({ color: "#22c55e" }) },
      makeService(),
      [makeTag({ color: "#22c55e" })],
    )
    fireEvent.click(screen.getByRole("radio", { name: "No color" }))
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() =>
      expect(service.tagUpdate).toHaveBeenCalledWith({
        reference: "tag_1",
        expectedRevision: 4,
        clearColor: true,
      }),
    )
  })

  it("keeps a legacy off-palette color selectable instead of dropping it", () => {
    renderEditor(
      { mode: "edit", tag: makeTag({ color: "brand-blue" }) },
      makeService(),
      [makeTag({ color: "brand-blue" })],
    )
    expect(screen.getByRole("radio", { name: "Custom color" })).toHaveAttribute("aria-checked", "true")
    expect(screen.getByRole("button", { name: "Save changes" })).toBeDisabled()
  })
})

describe("TagManagerDialog", () => {
  it("lists tags once with usage counts and search, without per-row swatches", async () => {
    const longName = "a-very-long-tag-name-that-keeps-going-and-going-production"
    const service = makeService({
      tagList: vi.fn(async () => [
        makeTag(),
        makeTag({ id: "tag_2", name: longName, normalizedName: longName, usageCount: 0, noteUsageCount: 0 }),
      ]),
    })
    renderManager(service)
    expect(await screen.findByText("production")).toBeInTheDocument()
    expect(screen.getByText(longName)).toBeInTheDocument()
    expect(screen.getByText("3 credentials, 1 note")).toBeInTheDocument()
    // No permanent color swatches per row.
    expect(screen.queryByRole("radio", { name: "Blue" })).not.toBeInTheDocument()
    // Search filters, and clearing restores.
    const user = userEvent.setup()
    await user.type(screen.getByLabelText("Search tags"), "very-long")
    await waitFor(() => expect(screen.queryByText("production")).not.toBeInTheDocument())
    await user.clear(screen.getByLabelText("Search tags"))
    expect(await screen.findByText("production")).toBeInTheDocument()
  })

  it("opens create and edit through the shared editor with a fresh revision", async () => {
    const user = userEvent.setup()
    const { service } = renderManager(makeService())
    expect(await screen.findByText("production")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Create tag" }))
    expect(await screen.findByLabelText("Tag name")).toBeInTheDocument()
    await user.type(screen.getByLabelText("Tag name"), "staging")
    fireEvent.click(screen.getByRole("radio", { name: "Red" }))
    await user.click(screen.getByRole("button", { name: "Create tag" }))
    await waitFor(() =>
      expect(service.tagCreate).toHaveBeenCalledWith({ name: "staging", color: "#ef4444" }),
    )
  })

  it("confirms merge with affected counts before calling the engine", async () => {
    const user = userEvent.setup()
    const { service } = renderManager(makeService({
      tagList: vi.fn(async () => [
        makeTag(),
        makeTag({ id: "tag_2", name: "legacy", normalizedName: "legacy", usageCount: 2, noteUsageCount: 0, revision: 1 }),
      ]),
    }))
    expect(await screen.findByText("production")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Actions for production" }))
    await user.click(await screen.findByRole("menuitem", { name: /Merge into another tag/ }))
    expect(await screen.findByText("Merge tag")).toBeInTheDocument()
    expect(screen.getByText(/production is on 3 credentials, 1 note/)).toBeInTheDocument()
    expect(service.tagMerge).not.toHaveBeenCalled()
    await user.click(await screen.findByRole("radio", { name: /legacy/ }))
    await user.click(screen.getByRole("button", { name: "Merge tags" }))
    await waitFor(() =>
      expect(service.tagMerge).toHaveBeenCalledWith({ source: "tag_1", target: "tag_2", expectedRevision: 4 }),
    )
  })

  it("confirms removal stating associations and that items survive", async () => {
    const user = userEvent.setup()
    const { service } = renderManager(makeService())
    expect(await screen.findByText("production")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Actions for production" }))
    await user.click(await screen.findByRole("menuitem", { name: /Remove tag/ }))
    expect(await screen.findByText("Remove tag?")).toBeInTheDocument()
    expect(screen.getByText(/never deleted by tag removal/)).toBeInTheDocument()
    expect(service.tagRemove).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: "Remove tag" }))
    await waitFor(() =>
      expect(service.tagRemove).toHaveBeenCalledWith({ reference: "tag_1", expectedRevision: 4, confirmed: true }),
    )
  })

  it("shows an honest empty state with a create action", async () => {
    const service = makeService({ tagList: vi.fn(async () => []) })
    renderManager(service)
    expect(await screen.findByText("No tags in this vault yet.")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Create the first tag" })).toBeInTheDocument()
  })
})
