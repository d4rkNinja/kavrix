import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import {
  DateTimePicker,
  formatPickedDateTime,
  isIsoDateString,
  isIsoDateTimeString,
} from "./date-time-picker"

describe("DateTimePicker helpers", () => {
  it("accepts canonical UTC timestamps and date-only values", () => {
    expect(isIsoDateTimeString("2026-06-30T12:00:00Z")).toBe(true)
    expect(isIsoDateTimeString("2026-06-30T12:00:00.000Z")).toBe(true)
    expect(isIsoDateTimeString("2026-06-30")).toBe(false)
    expect(isIsoDateString("2026-06-30")).toBe(true)
    expect(isIsoDateString("2026-06-30T12:00:00Z")).toBe(false)
  })

  it("formats picked values for humans instead of echoing raw ISO text", () => {
    expect(formatPickedDateTime("2026-06-30", false)).toMatch(/Jun|30.*2026/)
    expect(formatPickedDateTime("2026-06-30T12:00:00Z", true)).not.toContain("T12:00:00")
    expect(formatPickedDateTime("", true)).toBe("")
  })
})

describe("DateTimePicker date-only mode", () => {
  it("emits a YYYY-MM-DD value when a day is picked", async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(
      <DateTimePicker id="dob" value="" withTime={false} onChange={onChange} ariaLabel="Date of birth" />,
    )
    await user.click(screen.getByRole("button", { name: "Date of birth" }))
    const grid = await screen.findByRole("grid")
    const day = Array.from(grid.querySelectorAll("button")).find((button) =>
      /15/.test(button.textContent ?? ""),
    )
    expect(day).toBeDefined()
    await user.click(day as HTMLElement)
    await waitFor(() => expect(onChange).toHaveBeenCalled())
    const emitted = onChange.mock.calls.at(-1)?.[0] as string
    expect(emitted).toMatch(/^\d{4}-\d{2}-15$/)
  })

  it("shows no time controls in date-only mode", async () => {
    const user = userEvent.setup()
    render(
      <DateTimePicker id="dob2" value="2026-01-02" withTime={false} onChange={() => {}} ariaLabel="Date" />,
    )
    await user.click(screen.getByRole("button", { name: "Date" }))
    expect(screen.queryByLabelText("Hour")).not.toBeInTheDocument()
  })
})

describe("DateTimePicker datetime mode", () => {
  it("emits UTC when local time controls change", async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(
      <DateTimePicker
        id="exp"
        value="2026-01-02T03:04:05Z"
        onChange={onChange}
        ariaLabel="Expires at"
      />,
    )
    await user.click(screen.getByRole("button", { name: "Expires at" }))
    const hour = screen.getByLabelText("Hour")
    await user.clear(hour)
    await user.type(hour, "12")
    await waitFor(() => expect(onChange).toHaveBeenCalled())
    const emitted = onChange.mock.calls.at(-1)?.[0] as string
    // The emitted UTC instant must represent the picked local wall time
    // (hour 12 on the same local day the stored value opened with).
    const local = new Date(emitted)
    const storedLocal = new Date("2026-01-02T03:04:05Z")
    expect(local.getHours()).toBe(12)
    expect(local.getDate()).toBe(storedLocal.getDate())
  })
})

describe("DateTimePicker clear control", () => {
  it("clears a set value and hides the control when empty", async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    const { rerender } = render(
      <DateTimePicker id="exp2" value="2026-01-02T03:04:05Z" clearable onChange={onChange} ariaLabel="Expires at" />,
    )
    await user.click(screen.getByRole("button", { name: "Clear date" }))
    expect(onChange).toHaveBeenCalledWith("")
    rerender(
      <DateTimePicker id="exp2" value="" clearable onChange={onChange} ariaLabel="Expires at" />,
    )
    expect(screen.queryByRole("button", { name: "Clear date" })).not.toBeInTheDocument()
  })
})
