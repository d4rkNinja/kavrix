import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import { IncompleteInspectionAction } from "./components/IncompleteInspectionAction"
import type { OnboardingDraft } from "./contracts/form"
import { createMockOnboardingService } from "@/test/mock-onboarding-service"

const draft: OnboardingDraft = {
  mode: "create",
  additionalProfile: false,
  existingProfileIds: [],
  profileId: "default",
  storageType: "mongodb",
  localDataFile: "/tmp/kavrix/container.kvx",
  mongoDatabase: "kavrix",
  mongoDatabaseCollection: "databases",
  mongoVaultCollection: "vaults",
  mongoAllowInsecureTransport: false,
  keyFile: "/tmp/kavrix/owner.key",
  recoveryFile: "/tmp/kavrix/recovery.kvx",
  vaultName: "Personal",
  recoveryAcknowledged: true,
}

describe("incomplete inspection action", () => {
  it("sends a MongoDB inspection URI once, clears it, and never browser-persists it", async () => {
    const inspectionSecret = "mongodb+srv://inspection-sentinel-94ca@example.invalid/kavrix"
    const service = createMockOnboardingService()
    const user = userEvent.setup()
    render(<IncompleteInspectionAction draft={draft} service={service} />)

    const input = screen.getByLabelText("MongoDB URI for one-time inspection")
    await user.type(input, inspectionSecret)
    await user.click(screen.getByRole("button", { name: "Inspect incomplete setup" }))

    await waitFor(() => expect(service.inspectIncomplete).toHaveBeenCalledTimes(1))
    expect(service.inspectIncomplete).toHaveBeenCalledWith(
      expect.objectContaining({ mongoUri: inspectionSecret }),
    )
    await waitFor(() => expect(input).toHaveValue(""))
    expect(
      await screen.findByText("Backend inspection: no incomplete setup found"),
    ).toBeInTheDocument()
    expect(document.body.innerHTML).not.toContain(inspectionSecret)
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })

  it("omits the server credential when left empty so backend uncertainty is explicit", async () => {
    const service = createMockOnboardingService()
    const user = userEvent.setup()
    render(<IncompleteInspectionAction draft={draft} service={service} />)

    await user.click(screen.getByRole("button", { name: "Inspect incomplete setup" }))

    await waitFor(() => expect(service.inspectIncomplete).toHaveBeenCalledTimes(1))
    expect(service.inspectIncomplete).toHaveBeenCalledWith(
      expect.not.objectContaining({ mongoUri: expect.anything() }),
    )
  })

  it("does not render a MongoDB URI input for local storage inspection", () => {
    const service = createMockOnboardingService()
    render(
      <IncompleteInspectionAction
        draft={{ ...draft, storageType: "local" }}
        service={service}
      />,
    )

    expect(
      screen.queryByLabelText("MongoDB URI for one-time inspection"),
    ).not.toBeInTheDocument()
  })
})
