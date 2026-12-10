import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { MarkdownPreview } from "./MarkdownPreview"

describe("MarkdownPreview rendering", () => {
  it("renders headings, emphasis, inline code, and strikethrough", () => {
    render(
      <MarkdownPreview
        content={"# Title\n\nSome **bold** and *italic* and `code` and ~~gone~~ text."}
      />,
    )
    expect(screen.getByRole("heading", { level: 1, name: "Title" })).toBeInTheDocument()
    expect(screen.getByText("bold").tagName).toBe("STRONG")
    expect(screen.getByText("italic").tagName).toBe("EM")
    expect(screen.getByText("code").tagName).toBe("CODE")
    expect(screen.getByText("gone").tagName).toBe("DEL")
  })

  it("renders a GFM table with header and body cells", () => {
    render(<MarkdownPreview content={"| Name | Value |\n| --- | --- |\n| Host | db.internal |"} />)
    expect(screen.getByRole("columnheader", { name: "Name" })).toBeInTheDocument()
    expect(screen.getByRole("cell", { name: "db.internal" })).toBeInTheDocument()
  })

  it("renders task list items as checkboxes", () => {
    render(<MarkdownPreview content={"- [x] done thing\n- [ ] open thing"} />)
    const boxes = screen.getAllByRole("checkbox")
    expect(boxes).toHaveLength(2)
    // Preview checkboxes are read-only: toggling one must never silently
    // mutate the note; edits happen in the source text.
    expect(boxes[0]).toHaveAttribute("readonly")
    expect(boxes[0]).toBeChecked()
    expect(boxes[1]).not.toBeChecked()
  })

  it("renders ordered and unordered lists", () => {
    render(<MarkdownPreview content={"1. first\n2. second\n\n- alpha\n- beta"} />)
    expect(screen.getByText("first").closest("ol")).not.toBeNull()
    expect(screen.getByText("alpha").closest("ul")).not.toBeNull()
  })
})

describe("MarkdownPreview safety", () => {
  it("never creates a navigable anchor, even for https links", () => {
    const { container } = render(
      <MarkdownPreview content={"See [docs](https://example.com/guide) and bare https://example.com/raw"} />,
    )
    expect(container.querySelector("a")).toBeNull()
    expect(screen.getByText("docs")).toBeInTheDocument()
  })

  it("strikes through unsafe link schemes instead of linking them", () => {
    const { container } = render(
      <MarkdownPreview content={"[click](javascript:alert(1)) and [file](file:///etc/passwd)"} />,
    )
    expect(container.querySelector("a")).toBeNull()
    const unsafe = screen.getByText("click")
    expect(unsafe.className).toContain("line-through")
  })

  it("never loads a remote image; alt text is shown as a chip", () => {
    const { container } = render(<MarkdownPreview content={"![diagram](https://evil.example/x.png)"} />)
    expect(container.querySelector("img")).toBeNull()
    expect(screen.getByText("diagram")).toBeInTheDocument()
  })

  it("treats raw HTML as text, never markup", () => {
    const { container } = render(
      <MarkdownPreview content={"<script>alert(1)</script> and <b>not bold</b>"} />,
    )
    expect(container.querySelector("script")).toBeNull()
    expect(screen.getByText(/alert\(1\)/)).toBeInTheDocument()
  })

  it("strips control characters from rendered text", () => {
    const { container } = render(<MarkdownPreview content={"before[31mred[0m after"} />)
    const text = container.textContent ?? ""
    expect(text).not.toContain("\u001b")
    expect(text).toContain("before")
    expect(text).toContain("after")
  })
})
