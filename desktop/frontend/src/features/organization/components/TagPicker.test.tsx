import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { OrganizationService, TagDetails } from "../contracts"
import { TagPicker } from "./TagPicker"

afterEach(cleanup)

function tag(id: string, name: string): TagDetails {
  return {
    id,
    name,
    normalizedName: name.toLowerCase(),
    usageCount: 1,
    noteUsageCount: 0,
    revision: 0,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
  }
}

function fakeService(tags: TagDetails[]): OrganizationService {
  return {
    isBackendAvailable: () => true,
    tagList: vi.fn(async () => tags),
  } as unknown as OrganizationService
}

describe("TagPicker", () => {
  it("adds an existing tag from the dropdown", async () => {
    const onChange = vi.fn()
    render(<TagPicker service={fakeService([tag("t1", "production")])} selected={[]} onChange={onChange} />)
    const input = screen.getByRole("combobox")
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: "prod" } })
    const option = await screen.findByRole("option", { name: /production/ })
    fireEvent.click(option)
    expect(onChange).toHaveBeenCalledWith(["production"])
  })

  it("creates a new tag inline", async () => {
    const onChange = vi.fn()
    render(<TagPicker service={fakeService([])} selected={[]} onChange={onChange} />)
    const input = screen.getByRole("combobox")
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: "rotation-required" } })
    const create = await screen.findByRole("option", { name: /Create/ })
    fireEvent.click(create)
    expect(onChange).toHaveBeenCalledWith(["rotation-required"])
  })

  it("does not offer duplicates", async () => {
    const onChange = vi.fn()
    render(
      <TagPicker
        service={fakeService([tag("t1", "production")])}
        selected={["production"]}
        onChange={onChange}
      />,
    )
    const input = screen.getByRole("combobox")
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: "production" } })
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.queryByRole("option", { name: /^production/ })).toBeNull()
    expect(screen.queryByRole("option", { name: /Create/ })).toBeNull()
    expect(onChange).not.toHaveBeenCalled()
  })

  it("removes a selected chip", () => {
    const onChange = vi.fn()
    render(<TagPicker service={fakeService([])} selected={["prod", "db"]} onChange={onChange} />)
    fireEvent.click(screen.getByRole("button", { name: "Remove tag prod" }))
    expect(onChange).toHaveBeenCalledWith(["db"])
  })

  it("removes the last chip on backspace in an empty input", () => {
    const onChange = vi.fn()
    render(<TagPicker service={fakeService([])} selected={["prod", "db"]} onChange={onChange} />)
    fireEvent.keyDown(screen.getByRole("combobox"), { key: "Backspace" })
    expect(onChange).toHaveBeenCalledWith(["prod"])
  })

  it("offers no create option when allowCreate is false (filter surfaces)", async () => {
    const onChange = vi.fn()
    render(
      <TagPicker service={fakeService([tag("t1", "production")])} selected={[]} onChange={onChange} allowCreate={false} />,
    )
    const input = screen.getByRole("combobox")
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: "brand-new" } })
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.queryByRole("option", { name: /Create/ })).toBeNull()
    expect(onChange).not.toHaveBeenCalled()
  })

  it("rejects names over the engine 64-byte limit inline", async () => {
    const onChange = vi.fn()
    render(<TagPicker service={fakeService([])} selected={[]} onChange={onChange} />)
    const input = screen.getByRole("combobox")
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: "x".repeat(65) } })
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.queryByRole("option", { name: /Create/ })).toBeNull()
  })

  it("shows a load failure with retry instead of silently emptying", async () => {
    const service = {
      isBackendAvailable: () => true,
      tagList: vi.fn(async () => {
        throw new Error("backend offline")
      }),
    } as unknown as OrganizationService
    render(<TagPicker service={service} selected={[]} onChange={vi.fn()} />)
    expect(await screen.findByText(/Tags could not be loaded/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument()
  })
})
