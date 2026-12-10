import { vi } from "vitest"

import type {
  OnboardingGeneratePassphraseRequest,
  OnboardingInitializationRequest,
  OnboardingInitializeRequest,
  OnboardingInitializationResult,
  OnboardingProgressEventPayload,
  OnboardingRegisterExistingRequest,
  OnboardingService,
} from "@/features/onboarding"

export interface MockOnboardingService extends OnboardingService {
  initializeRequests: OnboardingInitializeRequest[]
  registerExistingRequests: OnboardingRegisterExistingRequest[]
  progressHandlers: ((event: OnboardingProgressEventPayload) => void)[]
  emitProgress: (event: OnboardingProgressEventPayload) => void
}

export const registeredExistingResult: OnboardingInitializationResult = {
  status: "completed",
  outcome: "registered",
  profileId: "second",
  databaseId: "database-1",
  vaultId: "",
  storageType: "local",
  storageLocation: "/tmp/existing/container.kvx",
  keyFile: "/tmp/existing/owner.key",
  recoveryFile: "",
  recoveryReady: false,
  verification: {
    keyFileAuthenticated: true,
    datastoreReadbackAuthenticated: true,
    recoveryKitAuthenticated: false,
    profileSelected: true,
  },
}

export const completedInitializationResult: OnboardingInitializationResult = {
  status: "completed",
  outcome: "created",
  profileId: "default",
  databaseId: "database-1",
  vaultId: "vault-1",
  storageType: "local",
  storageLocation: "/tmp/kavrix/container.kvx",
  keyFile: "/tmp/kavrix/owner.key",
  recoveryFile: "/tmp/kavrix/recovery.kvx",
  recoveryReady: true,
  verification: {
    keyFileAuthenticated: true,
    datastoreReadbackAuthenticated: true,
    recoveryKitAuthenticated: true,
    profileSelected: true,
  },
}

export function createMockOnboardingService({
  available = true,
  initializeImplementation,
  registerExistingImplementation,
  statusResult,
  defaultsResult,
}: {
  available?: boolean
  initializeImplementation?: (
    request: OnboardingInitializationRequest,
  ) => Promise<OnboardingInitializationResult>
  registerExistingImplementation?: (
    request: OnboardingRegisterExistingRequest,
  ) => Promise<OnboardingInitializationResult>
  statusResult?: Awaited<ReturnType<OnboardingService["status"]>>
  defaultsResult?: Awaited<ReturnType<OnboardingService["defaults"]>>
} = {}): MockOnboardingService {
  const initializeRequests: OnboardingInitializeRequest[] = []
  const registerExistingRequests: OnboardingRegisterExistingRequest[] = []
  const progressHandlers: ((event: OnboardingProgressEventPayload) => void)[] = []
  const unavailable = new Error("backend unavailable")

  return {
    isBackendAvailable: () => available,
    status: vi.fn(
      async () =>
        statusResult ?? {
          state: "not-configured" as const,
          canInitialize: true,
        },
    ),
    defaults: vi.fn(
      async () =>
        defaultsResult ?? {
          profileId: "default",
          storage: {
            type: "local" as const,
            dataFile: "/tmp/kavrix/container.kvx",
          },
          keyFile: "/tmp/kavrix/owner.key",
          recoveryFile: "/tmp/kavrix/recovery.kvx",
          vault: { name: "Personal" },
        },
    ),
    validateStorage: vi.fn(async () => ({ valid: true, issues: [] })),
    testConnection: vi.fn(async () => ({ connected: true, transactionCapable: true })),
    generatePassphrase: vi.fn(
      async ({ reference, length }: OnboardingGeneratePassphraseRequest) => ({
        passphrase: `${reference}!Aa9${"mQ2#".repeat(32)}`.slice(
          0,
          Math.max(length, 24),
        ),
      }),
    ),
    validatePassphrase: vi.fn(async () => ({
      valid: true,
      issues: [],
      strength: { score: 3 as const, label: "strong" as const, feedback: [] },
    })),
    validateVault: vi.fn(async () => ({ valid: true, issues: [] })),
    validateRecovery: vi.fn(async () => ({
      valid: true,
      issues: [],
      strength: { score: 3 as const, label: "strong" as const, feedback: [] },
    })),
    preview: vi.fn(async () => ({
      valid: true,
      issues: [],
      plan: {
        profileId: "default",
        storageType: "local" as const,
        storageLocation: "/tmp/kavrix/container.kvx",
        keyFile: "/tmp/kavrix/owner.key",
        vaultName: "Personal",
        recoveryFile: "/tmp/kavrix/recovery.kvx",
      },
    })),
    initialize: vi.fn(async (request: OnboardingInitializeRequest) => {
      initializeRequests.push(request)
      if (!available) {
        throw unavailable
      }
      return initializeImplementation
        ? initializeImplementation(request)
        : completedInitializationResult
    }),
    registerExisting: vi.fn(async (request: OnboardingRegisterExistingRequest) => {
      registerExistingRequests.push(request)
      if (!available) {
        throw unavailable
      }
      return registerExistingImplementation
        ? registerExistingImplementation(request)
        : registeredExistingResult
    }),
    cancelInitialization: vi.fn(async () => {}),
    inspectIncomplete: vi.fn(async () => ({
      state: "none" as const,
      retrySafe: true,
      artifacts: [],
      guidance: [],
    })),
    pickDirectory: vi.fn(async () => {
      if (!available) {
        throw unavailable
      }
      return { path: null }
    }),
    pickFile: vi.fn(async () => {
      if (!available) {
        throw unavailable
      }
      return { path: null }
    }),
    subscribeProgress: vi.fn(async (handler) => {
      progressHandlers.push(handler)
      return () => {}
    }),
    initializeRequests,
    registerExistingRequests,
    progressHandlers,
    emitProgress: (event) => {
      for (const handler of progressHandlers) {
        handler(event)
      }
    },
  }
}
