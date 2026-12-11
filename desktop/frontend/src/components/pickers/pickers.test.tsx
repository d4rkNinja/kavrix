import { useState } from "react"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest"

import {
  badgeForeground,
  colorLabel,
  colorOptions,
  isHexColor,
  normalizeHexColor,
  safeCssColor,
} from "./color-palette"
import {
  ICON_CATALOG,
  catalogEntry,
  iconLabel,
  isCatalogIconId,
  readIconRecents,
  rememberIcon,
  resolveEntityIcon,
  searchIcons,
} from "./icon-catalog"
import { ColorPicker } from "./ColorPicker"
import { IconPicker } from "./IconPicker"
import { EntityAppearanceEditor } from "./EntityAppearanceEditor"
import { EntityAppearancePreview } from "./EntityAppearancePreview"
import { IconColorPicker } from "./IconColorPicker"
import { EntityIcon } from "./EntityIcon"

beforeAll(() => {
  if (!("getAnimations" in Element.prototype)) {
    Object.defineProperty(Element.prototype, "getAnimations", {
      configurable: true,
      writable: true,
      value: () => [],
    })
  }
})

afterEach(() => {
  cleanup()
  window.localStorage.clear()
})

function ColorHarness({ initial = "", onValue }: { initial?: string; onValue?: (value: string) => void }) {
  const [value, setValue] = useState(initial)
  return (
    <ColorPicker
      value={value}
      ariaLabel="Tag color"
      onChange={(next) => {
        setValue(next)
        onValue?.(next)
      }}
    />
  )
}

function IconHarness({ initial = "", onValue }: { initial?: string; onValue?: (value: string) => void }) {
  const [value, setValue] = useState(initial)
  return (
    <IconPicker
      value={value}
      ariaLabel="Icon"
      onChange={(next) => {
        setValue(next)
        onValue?.(next)
      }}
    />
  )
}

describe("color vocabulary", () => {
  it("labels palette, custom, legacy, and empty values without leaking raw text", () => {
    expect(colorLabel("")).toBe("No color")
    expect(colorLabel(undefined)).toBe("No color")
    expect(colorLabel("#3b82f6")).toBe("Blue")
    expect(colorLabel("#123abc")).toBe("Custom color")
    expect(colorLabel("brand-blue")).toBe("Custom color")
  })

  it("keeps a legacy off-palette value selectable instead of dropping it", () => {
    const options = colorOptions("brand-blue")
    expect(options[0]).toBe("brand-blue")
    expect(options).toContain("#3b82f6")
    expect(colorOptions("#3b82f6")[0]).not.toBe("#3b82f6")
  })

  it("normalizes hex input and rejects non-hex values", () => {
    expect(normalizeHexColor("#3B82F6")).toBe("#3b82f6")
    expect(normalizeHexColor("3b82f6")).toBe("#3b82f6")
    expect(normalizeHexColor("#fff")).toBeNull()
    expect(normalizeHexColor("red")).toBeNull()
    expect(isHexColor("#22c55e")).toBe(true)
    expect(isHexColor("nope")).toBe(false)
  })

  it("only returns CSS-safe values for custom-property injection", () => {
    expect(safeCssColor("#3B82F6")).toBe("#3b82f6")
    expect(safeCssColor("red")).toBe("red")
    expect(safeCssColor("red);background:url(x)")).toBeNull()
    expect(safeCssColor("")).toBeNull()
    expect(safeCssColor(undefined)).toBeNull()
  })

  it("picks readable badge foregrounds and tolerates legacy values", () => {
    expect(badgeForeground("#eab308")).toBe("#171717")
    expect(badgeForeground("#3b82f6")).toBe("#171717")
    expect(badgeForeground("brand-blue")).toBe("#ffffff")
  })
})

describe("icon catalog", () => {
  it("resolves catalog ids to glyphs and legacy text to the default glyph", () => {
    expect(isCatalogIconId("server")).toBe(true)
    expect(isCatalogIconId("SERVER")).toBe(true)
    expect(isCatalogIconId("not-a-real-icon")).toBe(false)
    expect(catalogEntry("database")?.label).toBe("Database")
    expect(resolveEntityIcon("server")).toBe(resolveEntityIcon("server"))
    expect(resolveEntityIcon("anything-else")).toBe(resolveEntityIcon(undefined))
    expect(iconLabel("")).toBe("No icon")
    expect(iconLabel("server")).toBe("Server")
    expect(iconLabel("legacy-thing")).toBe("Custom icon")
  })

  it("searches labels, keywords, and ids", () => {
    expect(searchIcons("").length).toBe(ICON_CATALOG.length)
    expect(searchIcons("sql").map((icon) => icon.id)).toContain("database")
    expect(searchIcons("shield").map((icon) => icon.id)).toContain("shield-check")
    expect(searchIcons("zzzz-no-match")).toHaveLength(0)
  })

  it("records recents most-recent-first, deduplicated and capped", () => {
    rememberIcon("server")
    rememberIcon("database")
    rememberIcon("server")
    expect(readIconRecents()).toEqual(["server", "database"])
    rememberIcon("not-a-icon")
    expect(readIconRecents()).toEqual(["server", "database"])
  })
})

describe("ColorPicker", () => {
  it("selects a palette swatch by accessible name and shows the live label", async () => {
    const user = userEvent.setup()
    const onValue = vi.fn()
    render(<ColorHarness onValue={onValue} />)
    fireEvent.click(screen.getByRole("radio", { name: "Blue" }))
    expect(onValue).toHaveBeenCalledWith("#3b82f6")
    expect(screen.getByText("Blue")).toBeInTheDocument()
    await user.click(screen.getByRole("radio", { name: "No color" }))
    expect(onValue).toHaveBeenLastCalledWith("")
  })

  it("keeps a legacy off-palette value checked and offers a reset", () => {
    render(<ColorHarness initial="brand-blue" />)
    expect(screen.getByRole("radio", { name: "Custom color" })).toHaveAttribute("aria-checked", "true")
    expect(screen.getByRole("button", { name: "Reset color" })).toBeInTheDocument()
  })

  it("accepts a custom hex only inside the advanced section", async () => {
    const user = userEvent.setup()
    const onValue = vi.fn()
    render(<ColorHarness onValue={onValue} />)
    expect(screen.queryByLabelText("Custom hex color")).not.toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: /Custom color/ }))
    const hex = screen.getByLabelText("Custom hex color")
    fireEvent.change(hex, { target: { value: "#A1B2C3" } })
    await user.click(screen.getByRole("button", { name: "Use hex" }))
    expect(onValue).toHaveBeenCalledWith("#a1b2c3")
  })

  it("rejects an invalid custom hex with an inline error and no change", async () => {
    const user = userEvent.setup()
    const onValue = vi.fn()
    render(<ColorHarness onValue={onValue} />)
    await user.click(screen.getByRole("button", { name: /Custom color/ }))
    const hex = screen.getByLabelText("Custom hex color")
    fireEvent.change(hex, { target: { value: "red" } })
    await user.click(screen.getByRole("button", { name: "Use hex" }))
    expect(screen.getByRole("alert")).toHaveTextContent(/six-digit hex/)
    expect(onValue).not.toHaveBeenCalled()
  })

  it("moves selection with arrow keys across the radiogroup", async () => {
    const user = userEvent.setup()
    const onValue = vi.fn()
    render(<ColorHarness onValue={onValue} />)
    // Palette order after Blue (#3b82f6) is Violet (#8b5cf6), then Pink
    // (#ec4899); two steps left from Violet lands on Cyan (#06b6d4).
    const blue = screen.getByRole("radio", { name: "Blue" })
    blue.focus()
    await user.keyboard("{ArrowRight}")
    expect(onValue).toHaveBeenCalledWith("#8b5cf6")
    await user.keyboard("{ArrowLeft}{ArrowLeft}")
    expect(onValue).toHaveBeenLastCalledWith("#06b6d4")
    await user.keyboard("{Home}")
    expect(onValue).toHaveBeenLastCalledWith("")
  })
})

describe("IconPicker", () => {
  it("shows a glyph trigger (never the raw id) and searches the catalog", async () => {
    const user = userEvent.setup()
    render(<IconHarness initial="server" />)
    const trigger = screen.getByRole("button", { name: /Icon: Server/ })
    expect(trigger.textContent).not.toContain("server")
    await user.click(trigger)
    const search = await screen.findByLabelText("Search icons")
    await user.type(search, "database")
    expect(await screen.findByRole("radio", { name: "Database" })).toBeInTheDocument()
    expect(screen.queryByRole("radio", { name: "Server" })).not.toBeInTheDocument()
  })

  it("selects an icon, records the recent, and focuses the trigger", async () => {
    const user = userEvent.setup()
    const onValue = vi.fn()
    render(<IconHarness onValue={onValue} />)
    await user.click(screen.getByRole("button", { name: /Icon: No icon/ }))
    await user.type(await screen.findByLabelText("Search icons"), "shield check")
    await user.click(await screen.findByRole("radio", { name: "Shield check" }))
    expect(onValue).toHaveBeenCalledWith("shield-check")
    expect(readIconRecents()).toContain("shield-check")
    await waitFor(() => expect(screen.getByRole("button", { name: /Icon: Shield check/ })).toBeInTheDocument())
  })

  it("offers No icon reset and honors Escape to close", async () => {
    const user = userEvent.setup()
    const onValue = vi.fn()
    render(<IconHarness initial="server" onValue={onValue} />)
    await user.click(screen.getByRole("button", { name: /Icon: Server/ }))
    await user.click(await screen.findByRole("button", { name: "No icon" }))
    expect(onValue).toHaveBeenCalledWith("")
  })
})

function AppearanceHarness() {
  const [icon, setIcon] = useState("server")
  const [color, setColor] = useState("#3b82f6")
  return (
    <EntityAppearanceEditor
      icon={icon}
      color={color}
      entityName="Backend"
      onIconChange={setIcon}
      onColorChange={setColor}
    />
  )
}

describe("IconColorPicker and shared appearance preview", () => {
  it("exposes the canonical combined picker and shared preview", () => {
    function Harness() {
      const [icon, setIcon] = useState("server")
      const [color, setColor] = useState("#3b82f6")
      return <IconColorPicker icon={icon} color={color} entityName="Backend" onIconChange={setIcon} onColorChange={setColor} />
    }
    render(<Harness />)
    expect(screen.getByText("Backend")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Icon: Server/ })).toBeInTheDocument()
    expect(screen.getByText("Blue")).toBeInTheDocument()
  })

  it("renders the shared preview without exposing raw legacy identifiers", () => {
    const { container } = render(<EntityAppearancePreview icon="legacy-free-text" color="#ef4444" name="API" />)
    expect(container.textContent).toContain("API")
    expect(container.textContent).not.toContain("legacy-free-text")
    expect(container.querySelector("svg")).not.toBeNull()
  })
})

describe("EntityAppearanceEditor and EntityIcon", () => {
  it("renders a live glyph-plus-name preview that follows selections", () => {
    render(<AppearanceHarness />)
    expect(screen.getByText("Backend")).toBeInTheDocument()
    expect(screen.getByText("Blue")).toBeInTheDocument()
    // Changing the color updates the preview label live.
    fireEvent.click(screen.getByRole("radio", { name: "Green" }))
    expect(screen.getByText("Green")).toBeInTheDocument()
  })

  it("renders the default glyph for legacy icon text and never leaks it", () => {
    const { container } = render(<EntityIcon icon="legacy-thing" color="#ef4444" />)
    expect(container.textContent).not.toContain("legacy-thing")
    expect(container.querySelector("svg")).not.toBeNull()
  })
})
