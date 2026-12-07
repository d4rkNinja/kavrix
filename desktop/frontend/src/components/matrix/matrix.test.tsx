import { describe, expect, it } from "vitest"
import { render, screen } from "@testing-library/react"

import {
  HealthMatrix,
  MatrixNumber,
  OutcomeStrip,
  SegmentedActivityChart,
  SegmentedProgress,
} from "./matrix"

describe("matrix visualizations", () => {
  it("renders the real value in a dot-matrix display", () => {
    render(<MatrixNumber value="128" label="Credentials" />)
    expect(screen.getByLabelText("Credentials: 128")).toBeInTheDocument()
  })

  it("lights the correct segment count", () => {
    const { container } = render(<SegmentedProgress filled={3} total={6} />)
    const lit = container.querySelectorAll(".bg-primary")
    expect(lit).toHaveLength(3)
  })

  it("describes health without relying on color alone", () => {
    render(<HealthMatrix cells={["ok", "bad", "idle"]} columns={3} />)
    expect(screen.getByLabelText("System health: 1 faults of 3 checks")).toBeInTheDocument()
  })

  it("summarizes segmented activity without inventing buckets", () => {
    render(
      <SegmentedActivityChart
        label="Injection activity"
        points={[
          { label: "01", value: 2 },
          { label: "02", value: 5 },
        ]}
      />,
    )
    expect(
      screen.getByLabelText("Injection activity: 7 total across 2 buckets. Peak 5 at 02."),
    ).toBeInTheDocument()
  })

  it("reports honest empty state when there is no activity", () => {
    render(<OutcomeStrip segments={[]} />)
    expect(screen.getByText("No activity recorded.")).toBeInTheDocument()
  })
})
