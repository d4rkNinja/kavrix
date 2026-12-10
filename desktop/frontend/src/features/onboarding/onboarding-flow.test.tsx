import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import { OnboardingScreen } from "./screens/OnboardingScreen"
import type { OnboardingInitializationResult } from "./contracts"
import { AppearanceProvider } from "@/features/appearance/provider"
import {
  completedInitializationResult,
  createMockOnboardingService,
  type MockOnboardingService,
} from "@/test/mock-onboarding-service"

const MASTER_SECRET = "master-secret-sentinel-9f27"
const RECOVERY_SECRET = "recovery-secret-sentinel-b41c"

function renderOnboarding(service: MockOnboardingService) {
  const user = userEvent.setup()
  render(
    <AppearanceProvider>
      <OnboardingScreen service={service} />
    </AppearanceProvider>,
  )
  return { user }
}

async function pathInput(
  user: ReturnType<typeof userEvent.setup>,
  label: string,
) {
  const existing = screen.queryByLabelText(label)
  if (existing) {
    return existing
  }
  await user.click(
    screen.getByRole("button", { name: /advanced: enter a custom path/i }),
  )
  return screen.findByLabelText(label)
}

async function begin(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "Begin setup" }))
  await pathInput(user, "Encrypted container file")
}

async function completeStorageStep(
  user: ReturnType<typeof userEvent.setup>,
  path = "/tmp/kavrix/container.kvx",
) {
  const input = await pathInput(user, "Encrypted container file")
  if (path === "/tmp/kavrix/container.kvx") {
    await waitFor(() => expect(input).toHaveValue("/tmp/kavrix/container.kvx"))
  }
  await user.clear(input)
  await user.type(input, path)
  await user.click(screen.getByRole("button", { name: "Continue" }))
  await pathInput(user, "Owner key file")
}

async function completeSecurityStep(
  user: ReturnType<typeof userEvent.setup>,
  keyPath = "/tmp/kavrix/owner.key",
) {
  const keyFile = await pathInput(user, "Owner key file")
  await user.clear(keyFile)
  await user.type(keyFile, keyPath)
  await user.type(screen.getByLabelText("Master passphrase"), MASTER_SECRET)
  await user.type(
    screen.getByLabelText("Confirm master passphrase"),
    MASTER_SECRET,
  )
  await user.click(screen.getByRole("button", { name: "Continue" }))
  await screen.findByLabelText("Vault name")
}

async function completeVaultStep(user: ReturnType<typeof userEvent.setup>) {
  const vaultName = await screen.findByLabelText("Vault name")
  await waitFor(() => expect(vaultName).toHaveValue("Personal"))
  await user.click(screen.getByRole("button", { name: "Continue" }))
  await pathInput(user, "Recovery kit file")
}

async function completeRecoveryStep(
  user: ReturnType<typeof userEvent.setup>,
  recoveryPath = "/tmp/kavrix/recovery.kvx",
) {
  const recoveryFile = await pathInput(user, "Recovery kit file")
  await user.clear(recoveryFile)
  await user.type(recoveryFile, recoveryPath)
  await user.type(screen.getByLabelText("Recovery passphrase"), RECOVERY_SECRET)
  await user.type(
    screen.getByLabelText("Confirm recovery passphrase"),
    RECOVERY_SECRET,
  )
  await user.click(
    screen.getByRole("checkbox", {
      name: /I understand that recovery material/i,
    }),
  )
  await user.click(screen.getByRole("button", { name: "Configure recovery" }))
  await screen.findByText("Review your configuration")
}

async function reachReview(
  user: ReturnType<typeof userEvent.setup>,
) {
  await begin(user)
  await completeStorageStep(user)
  await completeSecurityStep(user)
  await completeVaultStep(user)
  await completeRecoveryStep(user)
}

describe("onboarding flow", () => {
  // Full multi-step user-event flow; 20s is a load ceiling under parallel
  // workers, not a relaxed assertion.
  it("prevents future-step bypass, preserves backward state, supports stepper keys, and invalidates dependents", { timeout: 20_000 }, async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    await begin(user)
    const completionStep = screen.getByRole("button", { name: /^Completion/ })
    expect(completionStep).toHaveAttribute("aria-disabled", "true")
    await user.click(completionStep)
    expect((await pathInput(user, "Encrypted container file"))).toBeInTheDocument()

    const storageStep = screen.getByRole("button", { name: /^Storage/ })
    const welcomeStep = screen.getByRole("button", { name: /^Welcome/ })
    welcomeStep.focus()
    await user.keyboard("{ArrowRight}")
    expect(storageStep).toHaveFocus()
    expect(screen.getByRole("button", { name: /^Security/ })).not.toHaveFocus()
    // The current step is the last reachable one, so the edge clamps instead of wrapping.
    await user.keyboard("{ArrowRight}")
    expect(storageStep).toHaveFocus()
    await user.keyboard("{Home}")
    expect(welcomeStep).toHaveFocus()
    await user.keyboard("{End}")
    expect(storageStep).toHaveFocus()

    await completeStorageStep(user)
    expect(screen.getByRole("button", { name: /^Vault/ })).toHaveAttribute("aria-disabled", "true")

    await completeSecurityStep(user)
    await user.click(screen.getByRole("button", { name: "Back" }))
    const keyFile = await pathInput(user, "Owner key file")
    expect(keyFile).toHaveValue("/tmp/kavrix/owner.key")

    await user.click(screen.getByRole("button", { name: "Back" }))
    const storageInput = await pathInput(user, "Encrypted container file")
    expect(storageInput).toHaveValue("/tmp/kavrix/container.kvx")
    await user.clear(storageInput)
    await user.type(storageInput, "/tmp/kavrix/changed-container.kvx")

    expect(screen.getByRole("button", { name: /^Security/ })).toHaveAttribute("aria-disabled", "true")
    expect(screen.getByRole("button", { name: /^Vault/ })).toHaveAttribute("aria-disabled", "true")
    expect(screen.getByRole("button", { name: /^Recovery/ })).toHaveAttribute("aria-disabled", "true")
    expect(screen.getByRole("button", { name: /^Review/ })).toHaveAttribute("aria-disabled", "true")
  })

  it("maps authoritative validation feedback to the owning field and blocks advancement", async () => {
    const service = createMockOnboardingService()
    service.validatePassphrase = vi.fn(async () => ({
      valid: false,
      issues: [
        {
          field: "masterPassphrase",
          code: "too-short",
          message: "Master passphrase is too short.",
        },
      ],
      strength: { score: 0 as const, label: "very-weak" as const, feedback: [] },
    }))
    const { user } = renderOnboarding(service)

    await begin(user)
    await completeStorageStep(user)
    const keyFile = await pathInput(user, "Owner key file")
    await user.clear(keyFile)
    await user.type(keyFile, "/tmp/kavrix/owner.key")
    await user.type(screen.getByLabelText("Master passphrase"), MASTER_SECRET)
    await user.type(screen.getByLabelText("Confirm master passphrase"), MASTER_SECRET)
    await user.click(screen.getByRole("button", { name: "Continue" }))

    expect(await screen.findByText("Master passphrase is too short.")).toBeInTheDocument()
    expect(screen.getByLabelText("Master passphrase")).toBeInTheDocument()
    expect(screen.queryByLabelText("Vault name")).not.toBeInTheDocument()
  })

  it("generates a passphrase from an 8-character reference word and fills both fields", async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    await begin(user)
    await completeStorageStep(user)
    const keyFile = await pathInput(user, "Owner key file")
    await user.clear(keyFile)
    await user.type(keyFile, "/tmp/kavrix/owner.key")

    await user.click(
      screen.getByRole("button", { name: /generate a strong master passphrase/i }),
    )
    await user.type(await screen.findByLabelText("Reference word"), "Harbor42")
    await user.click(screen.getByRole("button", { name: "Generate" }))
    const generated = await screen.findByLabelText("Generated passphrase")
    const value = (generated as HTMLInputElement).value
    expect(value.startsWith("Harbor42")).toBe(true)
    expect(service.generatePassphrase).toHaveBeenCalledWith({
      reference: "Harbor42",
      length: 24,
    })

    await user.click(
      screen.getByRole("button", { name: /use this passphrase/i }),
    )
    expect(screen.getByLabelText("Master passphrase")).toHaveValue(value)
    expect(screen.getByLabelText("Confirm master passphrase")).toHaveValue(value)
  })

  it("prevents duplicate initialization, uses narrow progress, completes only on backend evidence, and never persists secrets", async () => {
    const resolution: {
      current: ((result: OnboardingInitializationResult) => void) | null
    } = { current: null }
    const initializationPromise = new Promise<OnboardingInitializationResult>(
      (resolve) => {
        resolution.current = resolve
      },
    )
    const service = createMockOnboardingService({
      initializeImplementation: () => initializationPromise,
    })
    const { user } = renderOnboarding(service)

    await reachReview(user)
    expect(document.body.innerHTML).not.toContain(MASTER_SECRET)
    expect(document.body.innerHTML).not.toContain(RECOVERY_SECRET)

    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    await screen.findByText("Backend validated the setup plan")

    const initializeButton = screen.getByRole("button", {
      name: "Create vault",
    })
    await user.click(initializeButton)
    await waitFor(() => expect(service.initialize).toHaveBeenCalledTimes(1))
    // Initialization takes over the screen with the branded progress overlay;
    // the review footer (and its submit control) is unmounted, so no second
    // submission path remains.
    expect(
      await screen.findByTestId("initialization-overlay"),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole("button", { name: "Create vault" }),
    ).not.toBeInTheDocument()

    const operationId = service.initializeRequests[0]?.operationId
    expect(operationId).toMatch(/^[A-Za-z0-9_-]{8,128}$/)
    service.emitProgress({
      operationId: "00000000-0000-4000-8000-000000000000",
      stage: "creating-vault",
      index: 6,
      total: 10,
      message: "Foreign operation progress",
    })
    expect(screen.queryByText("Foreign operation progress")).not.toBeInTheDocument()
    service.emitProgress({
      operationId: operationId ?? "missing",
      stage: "creating-vault",
      index: 6,
      total: 10,
      message: "Creating vault",
    })
    expect(await screen.findByText("Creating vault")).toBeInTheDocument()

    resolution.current?.(completedInitializationResult)
    expect(await screen.findByText("Vault initialized")).toBeInTheDocument()
    expect(screen.getByText("Owner key authenticated: verified")).toBeInTheDocument()

    expect(service.initializeRequests).toHaveLength(1)
    expect(service.initializeRequests[0]?.masterPassphrase).toBe(MASTER_SECRET)
    expect(service.initializeRequests[0]?.recoveryPassphrase).toBe(RECOVERY_SECRET)
    expect(document.body.innerHTML).not.toContain(MASTER_SECRET)
    expect(document.body.innerHTML).not.toContain(RECOVERY_SECRET)
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })


  it("sends the master passphrase to authoritative recovery validation for cross-passphrase comparison", async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    await begin(user)
    await completeStorageStep(user)
    await completeSecurityStep(user)
    await completeVaultStep(user)
    await completeRecoveryStep(user)

    expect(service.validateRecovery).toHaveBeenCalledWith(
      expect.objectContaining({
        masterPassphrase: MASTER_SECRET,
        recoveryPassphrase: RECOVERY_SECRET,
      }),
    )
  })

  it("locks stepper navigation during initialization and preserves reduced-motion and disabled accessibility hooks", async () => {
    const resolution: {
      current: ((result: OnboardingInitializationResult) => void) | null
    } = { current: null }
    const initializationPromise = new Promise<OnboardingInitializationResult>(
      (resolve) => {
        resolution.current = resolve
      },
    )
    const service = createMockOnboardingService({
      initializeImplementation: () => initializationPromise,
    })
    const { user } = renderOnboarding(service)

    await reachReview(user)
    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    await screen.findByText("Backend validated the setup plan")

    const reviewStep = screen.getByRole("button", { name: /^Review/ })
    expect(reviewStep).toHaveAttribute("aria-current", "step")
    expect(
      document.querySelector('[class*="motion-reduce:animate-none"]'),
    ).not.toBeNull()

    await user.click(
      screen.getByRole("button", { name: "Create vault" }),
    )
    await waitFor(() => expect(service.initialize).toHaveBeenCalledTimes(1))

    const stepper = screen.getByRole("navigation", {
      name: "Onboarding progress",
    })
    for (const button of stepper.querySelectorAll("button")) {
      expect(button).toHaveAttribute("aria-disabled", "true")
    }

    resolution.current?.(completedInitializationResult)
    expect(await screen.findByText("Vault initialized")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /^Completion/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    )
    expect(screen.getByRole("button", { name: /^Completion/ })).toHaveAttribute(
      "aria-current",
      "step",
    )
    expect(screen.getByRole("button", { name: /^Welcome/ })).toHaveAttribute(
      "aria-disabled",
      "true",
    )
  })

  it("requests backend cancellation without assuming cancellation until the authoritative initialization outcome", async () => {
    const control: {
      reject: ((reason?: unknown) => void) | null
    } = { reject: null }
    const initializationPromise = new Promise<OnboardingInitializationResult>(
      (_resolve, reject) => {
        control.reject = reject
      },
    )
    const service = createMockOnboardingService({
      initializeImplementation: () => initializationPromise,
    })
    const { user } = renderOnboarding(service)

    await reachReview(user)
    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    await screen.findByText("Backend validated the setup plan")
    await user.click(
      screen.getByRole("button", { name: "Create vault" }),
    )

    const cancelButton = await screen.findByRole("button", {
      name: "Request cancellation",
    })
    await user.click(cancelButton)
    await waitFor(() => expect(service.cancelInitialization).toHaveBeenCalledTimes(1))

    const requestedButton = await screen.findByRole("button", {
      name: "Cancellation requested",
    })
    expect(requestedButton).toBeDisabled()
    await user.click(requestedButton)
    expect(service.cancelInitialization).toHaveBeenCalledTimes(1)
    expect(
      screen.getByText(/cancellation is not confirmed until initialization finishes/i),
    ).toBeInTheDocument()

    control.reject?.({
      category: "cancelled",
      code: "CANCELLED",
      message:
        "initialization cancelled before datastore mutation; initialization-created files were removed",
    })

    expect(await screen.findByText("Initialization cancelled")).toBeInTheDocument()
    expect(
      screen.getByText(/final confirmed outcome/i),
    ).toBeInTheDocument()
    expect(screen.queryByText("Vault initialized")).not.toBeInTheDocument()
    expect(document.body.innerHTML).not.toContain(MASTER_SECRET)
    expect(document.body.innerHTML).not.toContain(RECOVERY_SECRET)
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })

  it("sends MongoDB URI only to typed validation and does not render or browser-persist it", async () => {
    const mongoSecret = "mongodb+srv://secret-sentinel-7ac9@example.invalid/kavrix"
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    await begin(user)
    await user.click(
      screen.getByRole("button", {
        name: /Advanced storage: zero-knowledge MongoDB/i,
      }),
    )
    await user.click(
      await screen.findByRole("radio", { name: /Zero-knowledge MongoDB/i }),
    )
    await user.type(screen.getByLabelText("Database"), "kavrix")
    await user.type(screen.getByLabelText("Database collection"), "databases")
    await user.type(screen.getByLabelText("Vault collection"), "vaults")
    await user.type(screen.getByLabelText("MongoDB connection URI"), mongoSecret)
    await user.click(screen.getByRole("button", { name: "Continue" }))

    await pathInput(user, "Owner key file")
    expect(service.validateStorage).toHaveBeenCalledWith(
      expect.objectContaining({ mongoUri: mongoSecret }),
    )
    expect(document.body.innerHTML).not.toContain(mongoSecret)
    expect(window.localStorage.length).toBe(0)
    expect(window.sessionStorage.length).toBe(0)
  })

  it("surfaces backend unavailability honestly and never enables browser-only initialization", async () => {
    const service = createMockOnboardingService({ available: false })
    const { user } = renderOnboarding(service)

    expect(screen.getByTestId("backend-foundation-warning")).toHaveTextContent(
      "nothing entered in this window alone creates or approves a vault",
    )
    await begin(user)
    await user.click(screen.getByRole("button", { name: "Choose file" }))
    expect(await screen.findByText(/file picker is unavailable/i)).toBeInTheDocument()

    const input = (await pathInput(user, "Encrypted container file"))
    await user.clear(input)
    await user.type(input, "/tmp/kavrix/container.kvx")
    await user.click(screen.getByRole("button", { name: "Continue" }))
    expect(await pathInput(user, "Owner key file")).toBeInTheDocument()

    await completeSecurityStep(user)
    await completeVaultStep(user)
    await completeRecoveryStep(user)
    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    expect(
      await screen.findByText(/backend cannot check the setup plan right now/i),
    ).toBeInTheDocument()
    // Without an authoritative backend validation there is no initialization
    // action at all, so browser-only setup cannot be started.
    expect(
      screen.queryByRole("button", { name: "Create vault" }),
    ).not.toBeInTheDocument()
    expect(screen.queryByText("Vault initialized")).not.toBeInTheDocument()
  })

  it("reflects the current step outcome in the stepper instead of masking it", async () => {
    const service = createMockOnboardingService()
    service.validatePassphrase = vi.fn(async () => ({
      valid: false,
      issues: [
        {
          field: "masterPassphrase",
          code: "too-short",
          message: "Master passphrase is too short.",
        },
      ],
      strength: { score: 0 as const, label: "very-weak" as const, feedback: [] },
    }))
    const { user } = renderOnboarding(service)

    function stepItem(id: string): HTMLElement {
      const item = document.querySelector<HTMLElement>(`[data-step-id="${id}"]`)
      expect(item, `missing stepper item #${id}`).not.toBeNull()
      return item as HTMLElement
    }

    expect(screen.getByRole("button", { name: /^Welcome/ })).toHaveAttribute(
      "aria-current",
      "step",
    )
    expect(stepItem("welcome")).toHaveAttribute("data-status", "in-progress")

    await begin(user)
    expect(screen.getByRole("button", { name: /^Storage/ })).toHaveAttribute(
      "aria-current",
      "step",
    )
    expect(stepItem("storage")).toHaveAttribute("data-status", "in-progress")
    expect(
      screen.getByRole("button", { name: /^Welcome/ }),
    ).not.toHaveAttribute("aria-current")

    await completeStorageStep(user)
    expect(stepItem("storage")).toHaveAttribute("data-status", "complete")

    const keyFile = await pathInput(user, "Owner key file")
    await user.clear(keyFile)
    await user.type(keyFile, "/tmp/kavrix/owner.key")
    await user.type(screen.getByLabelText("Master passphrase"), MASTER_SECRET)
    await user.type(
      screen.getByLabelText("Confirm master passphrase"),
      MASTER_SECRET,
    )
    await user.click(screen.getByRole("button", { name: "Continue" }))
    expect(
      await screen.findByText("Master passphrase is too short."),
    ).toBeInTheDocument()

    expect(screen.getByRole("button", { name: /^Security/ })).toHaveAttribute(
      "aria-current",
      "step",
    )
    expect(stepItem("security")).toHaveAttribute("data-status", "error")
    expect(stepItem("security")).toHaveTextContent(/needs attention/i)
    expect(stepItem("security")).not.toHaveTextContent(/current/i)

    await user.click(screen.getByRole("button", { name: "Back" }))
    await pathInput(user, "Encrypted container file")
    expect(stepItem("security")).toHaveAttribute("data-status", "error")
    expect(
      screen.getByRole("button", { name: /^Security/ }),
    ).not.toHaveAttribute("aria-current")
    expect(screen.getByRole("button", { name: /^Storage/ })).toHaveAttribute(
      "aria-current",
      "step",
    )
    expect(stepItem("storage")).toHaveAttribute("data-status", "complete")
  })

  it("resolves every aria-describedby reference to a rendered element across all steps", async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    let resolvedReferences = 0

    function expectReferencesToResolve(): void {
      const described = document.querySelectorAll("[aria-describedby]")
      for (const element of described) {
        const tokens = (element.getAttribute("aria-describedby") ?? "")
          .split(/\s+/)
          .filter(Boolean)
        expect(
          tokens.length,
          `aria-describedby on #${element.id} must not be empty`,
        ).toBeGreaterThan(0)
        for (const id of tokens) {
          expect(
            document.getElementById(id),
            `#${element.id || element.tagName} references missing element #${id}`,
          ).not.toBeNull()
          resolvedReferences += 1
        }
      }
    }

    // The welcome step has no described controls; the sweep starts with the first form step.
    await begin(user)
    expectReferencesToResolve()

    await user.click(
      screen.getByRole("button", {
        name: /Advanced storage: zero-knowledge MongoDB/i,
      }),
    )
    await user.click(
      await screen.findByRole("radio", { name: /Zero-knowledge MongoDB/i }),
    )
    expectReferencesToResolve()
    await user.click(
      screen.getByRole("radio", { name: /local encrypted container/i }),
    )
    expectReferencesToResolve()

    await completeStorageStep(user)
    expectReferencesToResolve()
    await completeSecurityStep(user)
    expectReferencesToResolve()
    await completeVaultStep(user)
    expectReferencesToResolve()
    await completeRecoveryStep(user)
    expectReferencesToResolve()
    // Not every step has described controls, but the sweep must have checked real references overall.
    expect(resolvedReferences).toBeGreaterThan(0)
  })

  it("associates validation errors with their owning fields through stable conditional ids", async () => {
    const service = createMockOnboardingService()
    service.validateVault = vi.fn(async () => ({
      valid: false,
      issues: [
        {
          field: "vault.name",
          code: "invalid-characters",
          message: "The vault name contains unsupported characters.",
        },
      ],
    }))
    const { user } = renderOnboarding(service)

    await begin(user)

    const dataFile = await pathInput(user, "Encrypted container file")
    expect(dataFile).toHaveAttribute(
      "aria-describedby",
      "storage-data-file-help",
    )
    expect(document.getElementById("storage-data-file-help")).not.toBeNull()

    await completeStorageStep(user)

    const ownerKey = await pathInput(user, "Owner key file")
    expect(ownerKey).toHaveAttribute("aria-describedby", "owner-key-file-help")
    expect(document.getElementById("owner-key-file-help")).not.toBeNull()

    await completeSecurityStep(user)

    const vaultName = await screen.findByLabelText("Vault name")
    expect(vaultName).toHaveAttribute("aria-describedby", "vault-name-help")

    await user.click(screen.getByRole("button", { name: "Continue" }))
    expect(
      await screen.findByText("The vault name contains unsupported characters."),
    ).toBeInTheDocument()

    const describedByTokens = (
      screen
        .getByLabelText("Vault name")
        .getAttribute("aria-describedby") ?? ""
    ).split(/\s+/)
    expect(describedByTokens).toContain("vault-name-help")
    expect(describedByTokens).toContain("vault-name-error")
    expect(document.getElementById("vault-name-error")).not.toBeNull()
    expect(
      screen.getByLabelText("Vault name"),
    ).toHaveAttribute("aria-invalid", "true")
  })

  it("wires MongoDB field errors to their inputs with conditional ids", async () => {
    const service = createMockOnboardingService()
    service.validateStorage = vi.fn(async () => ({
      valid: false,
      issues: [
        {
          field: "storage.database",
          code: "invalid-name",
          message: "The MongoDB database name is not valid.",
        },
      ],
    }))
    const { user } = renderOnboarding(service)

    await begin(user)
    await user.click(
      screen.getByRole("button", {
        name: /Advanced storage: zero-knowledge MongoDB/i,
      }),
    )
    await user.click(
      await screen.findByRole("radio", { name: /Zero-knowledge MongoDB/i }),
    )
    await user.type(screen.getByLabelText("Database"), "kavrix")
    await user.type(screen.getByLabelText("Database collection"), "databases")
    await user.type(screen.getByLabelText("Vault collection"), "vaults")
    await user.type(
      screen.getByLabelText("MongoDB connection URI"),
      "mongodb://localhost/kavrix",
    )

    const databaseInput = screen.getByLabelText("Database")
    expect(databaseInput).not.toHaveAttribute("aria-describedby")

    await user.click(screen.getByRole("button", { name: "Continue" }))
    expect(
      await screen.findByText("The MongoDB database name is not valid."),
    ).toBeInTheDocument()
    expect(screen.getByLabelText("Database")).toHaveAttribute(
      "aria-describedby",
      "mongo-database-error",
    )
    expect(document.getElementById("mongo-database-error")).not.toBeNull()
  })

  it("wires recovery kit file help and error to the input through stable ids", async () => {
    const service = createMockOnboardingService()
    service.validateRecovery = vi.fn(async () => ({
      valid: false,
      issues: [
        {
          field: "recoveryFile",
          code: "unsafe-destination",
          message: "The recovery kit destination is not safe.",
        },
      ],
      strength: null,
    }))
    const { user } = renderOnboarding(service)

    await begin(user)
    await completeStorageStep(user)
    await completeSecurityStep(user)
    await completeVaultStep(user)

    const recoveryFile = await pathInput(user, "Recovery kit file")
    expect(recoveryFile).toHaveAttribute(
      "aria-describedby",
      "recovery-kit-file-help",
    )
    expect(document.getElementById("recovery-kit-file-help")).not.toBeNull()
    expect(document.getElementById("recovery-kit-file-error")).toBeNull()

    await user.clear(recoveryFile)
    await user.type(recoveryFile, "/tmp/kavrix/recovery.kvx")
    await user.type(screen.getByLabelText("Recovery passphrase"), RECOVERY_SECRET)
    await user.type(
      screen.getByLabelText("Confirm recovery passphrase"),
      RECOVERY_SECRET,
    )
    await user.click(
      screen.getByRole("checkbox", {
        name: /I understand that recovery material/i,
      }),
    )
    await user.click(screen.getByRole("button", { name: "Configure recovery" }))

    expect(
      await screen.findByText("The recovery kit destination is not safe."),
    ).toBeInTheDocument()
    const tokens = (
      (await pathInput(user, "Recovery kit file")).getAttribute("aria-describedby") ??
      ""
    ).split(/\s+/)
    expect(tokens).toContain("recovery-kit-file-help")
    expect(tokens).toContain("recovery-kit-file-error")
    expect(document.getElementById("recovery-kit-file-error")).not.toBeNull()
  })

  it("presents truthful finish guidance on completion without a dead-end vault navigation button", async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    await reachReview(user)
    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    await screen.findByText("Backend validated the setup plan")
    await user.click(
      screen.getByRole("button", { name: "Create vault" }),
    )

    expect(await screen.findByText("Vault initialized")).toBeInTheDocument()

    expect(
      screen.queryByRole("button", { name: /continue to vault/i }),
    ).not.toBeInTheDocument()
    expect(
      screen.getByText(/unlock the vault once, then land in the workspace/i),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/move the recovery kit to separate secure storage/i),
    ).toBeInTheDocument()

    const statusButton = screen.getByRole("button", {
      name: "Re-check installation status",
    })
    expect(statusButton).toBeEnabled()
    const statusCallsBefore = vi.mocked(service.status).mock.calls.length
    await user.click(statusButton)
    await waitFor(() =>
      expect(vi.mocked(service.status).mock.calls.length).toBeGreaterThan(
        statusCallsBefore,
      ),
    )
    expect(
      await screen.findByText(/backend status: not-configured/i),
    ).toBeInTheDocument()
  })

  it("blocks owner, recovery, and container path collisions at the step where they occur", async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    await begin(user)
    const container = await pathInput(user, "Encrypted container file")
    await waitFor(() => expect(container).toHaveValue("/tmp/kavrix/container.kvx"))
    await user.clear(container)
    // The backend defaults already chose /tmp/kavrix/owner.key for the owner
    // key file; reusing it for the container must fail on this step.
    await user.type(container, "/tmp/kavrix/owner.key")
    await user.click(screen.getByRole("button", { name: "Continue" }))

    expect(
      await screen.findByText(/must use different files/i),
    ).toBeInTheDocument()
    expect(await pathInput(user, "Encrypted container file")).toBeInTheDocument()
    expect(screen.queryByLabelText("Vault name")).not.toBeInTheDocument()

    await user.clear(container)
    await user.type(container, "/tmp/kavrix/container.kvx")
    await user.click(screen.getByRole("button", { name: "Continue" }))
    await pathInput(user, "Owner key file")

    // Now collide the owner key file with the default recovery kit path.
    const keyFile = await pathInput(user, "Owner key file")
    await waitFor(() => expect(keyFile).toHaveValue("/tmp/kavrix/owner.key"))
    await user.clear(keyFile)
    await user.type(keyFile, "/tmp/kavrix/recovery.kvx")
    await user.type(screen.getByLabelText("Master passphrase"), MASTER_SECRET)
    await user.type(
      screen.getByLabelText("Confirm master passphrase"),
      MASTER_SECRET,
    )
    await user.click(screen.getByRole("button", { name: "Continue" }))

    expect(
      await screen.findByText(/must use different files/i),
    ).toBeInTheDocument()
    expect(await pathInput(user, "Owner key file")).toBeInTheDocument()
    expect(screen.queryByLabelText("Vault name")).not.toBeInTheDocument()
    expect(service.validatePassphrase).not.toHaveBeenCalled()
  })

  it("adds a second profile beside an existing installation without targeting it", async () => {
    const service = createMockOnboardingService({
      statusResult: {
        state: "configured",
        canInitialize: true,
        canAddProfile: true,
        profileId: "default",
        profiles: ["default"],
        message:
          "Kavrix is already configured. You can add another profile without overwriting it.",
      },
      defaultsResult: {
        profileId: "default",
        storage: {
          type: "local" as const,
          dataFile: "/tmp/kavrix/container.kvx",
        },
        keyFile: "/tmp/kavrix/owner.key",
        recoveryFile: "/tmp/kavrix/recovery.kvx",
        vault: { name: "Personal" },
      },
    })
    const { user } = renderOnboarding(service)

    expect(
      await screen.findByText("Adding a profile beside the existing setup"),
    ).toBeInTheDocument()
    expect(
      screen.queryByText("Existing or incomplete installation detected"),
    ).not.toBeInTheDocument()

    await begin(user)
    // Existing-installation defaults must not be prefilled into the second
    // setup; the reviewer has to choose fresh artifact destinations.
    const container = await pathInput(user, "Encrypted container file")
    expect(container).toHaveValue("")
    await completeStorageStep(user, "/tmp/kavrix-second/container.kvx")
    await completeSecurityStep(user, "/tmp/kavrix-second/owner.key")

    const profileInput = await screen.findByLabelText("New profile id")
    await user.type(profileInput, "default")
    await user.click(screen.getByRole("button", { name: "Continue" }))
    expect(
      await screen.findByText(/That profile id is already registered/i),
    ).toBeInTheDocument()
    expect(screen.queryByLabelText("Recovery kit file")).not.toBeInTheDocument()

    await user.clear(profileInput)
    await user.type(profileInput, "second")
    await user.click(screen.getByRole("button", { name: "Continue" }))
    await completeRecoveryStep(user, "/tmp/kavrix-second/recovery.kvx")

    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    await screen.findByText("Backend validated the setup plan")
    await user.click(screen.getByRole("button", { name: "Create vault" }))
    await screen.findByText("Vault initialized")

    expect(service.initializeRequests).toHaveLength(1)
    expect(service.initializeRequests[0]).toMatchObject({
      additionalProfile: true,
      profileId: "second",
      storage: {
        type: "local",
        dataFile: "/tmp/kavrix-second/container.kvx",
      },
      keyFile: "/tmp/kavrix-second/owner.key",
      recoveryFile: "/tmp/kavrix-second/recovery.kvx",
    })
  })

  it("reports configured-but-missing vault files instead of claiming they are stored", async () => {
    const service = createMockOnboardingService({
      statusResult: {
        state: "configured",
        canInitialize: true,
        canAddProfile: true,
        profileId: "default",
        profiles: ["default"],
        storageFilePresent: false,
        keyFilePresent: true,
        message:
          "This device has a Kavrix profile, but its vault file is not on this computer. Restore the vault and owner key files, or set up a new vault / register an existing one.",
      },
    })
    renderOnboarding(service)

    expect(
      await screen.findByText(
        "Configured vault files are missing on this computer",
      ),
    ).toBeInTheDocument()
    expect(
      screen.getByText(
        /This device has a Kavrix profile, but its vault file is not on this computer/i,
      ),
    ).toBeInTheDocument()
    expect(
      screen.queryByText("Adding a profile beside the existing setup"),
    ).not.toBeInTheDocument()
    expect(screen.queryByText(/Stored vault/i)).not.toBeInTheDocument()
  })

  it("registers an existing vault from its container, owner key, and passphrase", async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    await user.click(screen.getByLabelText("Use an existing vault"))
    await user.click(
      screen.getByRole("button", { name: "Continue with existing vault" }),
    )

    // Defaults for a fresh installation must not be presented as the
    // existing vault; the reviewer points at the real artifacts.
    const container = await pathInput(
      user,
      "Existing encrypted container file",
    )
    await user.clear(container)
    await user.type(container, "/tmp/existing/container.kvx")
    await user.click(screen.getByRole("button", { name: "Continue" }))

    const keyFile = await pathInput(user, "Existing owner key file")
    await user.clear(keyFile)
    await user.type(keyFile, "/tmp/existing/owner.key")
    await user.type(
      screen.getByLabelText("Existing master passphrase"),
      MASTER_SECRET,
    )
    expect(screen.queryByLabelText("Confirm master passphrase")).not.toBeInTheDocument()
    expect(
      screen.queryByRole("button", { name: /Generate a strong master passphrase/i }),
    ).not.toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Continue" }))

    // Profile id is collected; no new vault name, and the recovery step is
    // skipped entirely in existing-vault mode.
    const profileInput = await screen.findByLabelText("New profile id")
    expect(profileInput).toHaveValue("default")
    expect(screen.queryByLabelText("Vault name")).not.toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Continue" }))

    await screen.findByText("Review your configuration")
    expect(screen.queryByText("Recovery kit")).not.toBeInTheDocument()
    expect(screen.queryByText("Vault name")).not.toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    await screen.findByText("Setup entries are complete")
    await user.click(
      screen.getByRole("button", { name: "Register existing vault" }),
    )
    await screen.findByText("Existing vault registered")

    expect(service.registerExistingRequests).toHaveLength(1)
    expect(service.registerExistingRequests[0]).toMatchObject({
      profileId: "default",
      storage: {
        type: "local",
        dataFile: "/tmp/existing/container.kvx",
      },
      keyFile: "/tmp/existing/owner.key",
      passphrase: MASTER_SECRET,
    })
    expect(service.initializeRequests).toHaveLength(0)
    expect(document.body.textContent ?? "").not.toContain(MASTER_SECRET)

    // Completion copy must not claim a recovery kit was created or verified.
    expect(screen.queryByText(/Recovery kit authenticated/)).not.toBeInTheDocument()
    expect(screen.queryByLabelText("Recovery kit")).not.toBeInTheDocument()
    expect(screen.getByText(/Key bound to database in storage/)).toBeInTheDocument()
  })

  it("keeps internal engineering references out of user-facing copy", async () => {
    const service = createMockOnboardingService()
    const { user } = renderOnboarding(service)

    expect(document.body.textContent ?? "").not.toMatch(
      /KAV-ONB|KAV-CRED|ADR 0006|ADR 0007|Tauri|React\b|webview|\bIPC\b/,
    )

    await reachReview(user)
    expect(document.body.textContent ?? "").not.toMatch(
      /KAV-ONB|KAV-CRED|ADR 0006|ADR 0007|Tauri|React\b|webview|\bIPC\b/,
    )

    await user.click(screen.getByRole("button", { name: "Validate setup plan" }))
    await screen.findByText("Backend validated the setup plan")
    await user.click(
      screen.getByRole("button", { name: "Create vault" }),
    )
    await screen.findByText("Vault initialized")
    expect(document.body.textContent ?? "").not.toMatch(
      /KAV-ONB|KAV-CRED|ADR 0006|ADR 0007|Tauri|React\b|webview|\bIPC\b/,
    )
  })
})
