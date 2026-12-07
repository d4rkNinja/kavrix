import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { ActivityHeatmap } from "./ActivityHeatmap"

const range = {
  since: "2026-01-01T00:00:00.000Z",
  until: "2026-01-08T00:00:00.000Z",
  bucket: "day" as const,
}

describe("ActivityHeatmap", () => {
  it("densifies sparse response cells into visible zero-activity days inside the range", () => {
    render(
      <ActivityHeatmap
        range={range}
        heatmap={{ cells: [{ date: "2026-01-02", count: 4 }], max: 4 }}
      />,
    )

    expect(screen.getByLabelText("2026-01-01: 0 recorded")).toBeInTheDocument()
    expect(screen.getByLabelText("2026-01-02: 4 recorded")).toBeInTheDocument()
    expect(screen.getByLabelText("2026-01-08: 0 recorded")).toBeInTheDocument()
    expect(screen.getByText(/8 recorded|4 recorded/)).toBeInTheDocument()
  })

  it("uses range days returned by the service without inventing activity", () => {
    render(
      <ActivityHeatmap
        range={range}
        heatmap={{
          cells: [
            { date: "2026-01-01", count: 0 },
            { date: "2026-01-02", count: 2 },
          ],
          max: 2,
        }}
      />,
    )

    expect(screen.getByLabelText("2026-01-02: 2 recorded")).toBeInTheDocument()
    expect(screen.getByLabelText("2026-01-08: 0 recorded")).toBeInTheDocument()
  })
})
