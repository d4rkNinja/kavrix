import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type { KeyStatus, SecurityService } from "./contracts"
import { SecurityScreen } from "./screens/SecurityScreen"

const crypto = {
  authenticatedEncryption: "XChaCha20-Poly1305",
  keyDerivation: "Argon2id",
  purposeDerivation: "HKDF-SHA256",
  revisionAuthentication: "HMAC-SHA256",
  integrityDigest: "SHA-256",
  randomness: "operating-system-csprng",
  keyBytes: 32,
  nonceBytes: 24,
  authenticationTagBytes: 16,
  argon2idSaltBytes: 32,
  hkdfSaltBytes: 32,
  argon2idMemoryKibRange: { minimum: 8192, maximum: 1048576 },
  argon2idPassesRange: { minimum: 1, maximum: 8 },
  argon2idParallelismRange: { minimum: 1, maximum: 4 },
  maximumEnvelopeCiphertextBytes: 1048576,
  databaseEnvelopeFormat: "kavrix-db-envelope-v1",
  ownerKeyFileVersions: [1, 2],
  revisionAnchorFormatVersion: 1,
}

const key = {
  profileId: "default",
  keyFile: "/test/config/profiles/default/owner.key",
  fileExists: true,
  fileProtected: true,
  formatVersion: 1,
  databaseId: "database-id",
  keySlotId: "key-slot-id",
  databaseBindingMatchesProfile: true,
  kdfMemoryKib: 65536,
  kdfPasses: 3,
  kdfParallelism: 1,
  kdfParametersSupported: true,
  armorValid: true,
  anchorFile: "/test/config/profiles/default/revision-anchor",
  anchorExists: true,
  anchorProtected: true,
  authentication: "not-run",
  warnings: [],
}

const verification = {
  key: {
    profileId: "default",
    databaseId: "database-id",
    keySlotId: "key-slot-id",
    formatVersion: 1,
    fileValidated: true,
    passphraseAuthenticated: true,
    bindingVerified: true,
    databaseAccessVerified: true,
    catalogVerified: true,
    vaultCount: 1,
    vaultsVerified: true,
    anchorVerified: true,
    databaseRevision: 2,
  },
  revisionAnchorVerified: true,
  catalogVerified: true,
  vaultsVerified: true,
  result: "verified",
}

function serviceMock(
  overrides: { key?: Partial<KeyStatus>; warnings?: string[]; keyWarnings?: string[] } = {},
): SecurityService {
  const effectiveKey = { ...key, ...overrides.key, warnings: overrides.keyWarnings ?? key.warnings }
  return {
    isBackendAvailable: () => true,
    status: vi.fn(),
    inspect: vi.fn(async () => ({
      status: {
        crypto,
        key: effectiveKey,
        integrityVerification: "not-run",
        warnings: overrides.warnings ?? [],
      },
      vaultIsolation: "vault keys are separated",
      keyHierarchy: "portable key wraps database key",
      inspectionAuthenticated: false,
    })),
    verify: vi.fn(async () => verification),
    cryptoInformation: vi.fn(async () => crypto),
    integrityStatus: vi.fn(),
    keyStatus: vi.fn(),
    keyVerify: vi.fn(),
    changePassphrase: vi.fn(),
    copyProtected: vi.fn(),
    createShare: vi.fn(),
  } as unknown as SecurityService
}

describe("SecurityScreen", () => {
  it("renders overview and keeps cryptographic information collapsed by default", async () => {
    render(<SecurityScreen service={serviceMock()} />)
    expect(await screen.findByRole("heading", { name: /security/i })).toBeInTheDocument()
    expect(await screen.findByText("Owner key")).toBeInTheDocument()
    expect(screen.getByText(/not proof of verification/i)).toBeInTheDocument()
    expect(screen.queryByText("Authenticated encryption")).toBeInTheDocument()
    expect(screen.getByText("Cryptographic information")).toBeInTheDocument()
  })

  it("shows unavailable structural states without inventing verification", async () => {
    const user = userEvent.setup()
    render(
      <SecurityScreen
        service={serviceMock({
          key: {
            ...key,
            fileProtected: false,
            armorValid: false,
            databaseBindingMatchesProfile: null,
            kdfMemoryKib: null,
            kdfPasses: null,
            kdfParallelism: null,
            kdfParametersSupported: false,
            anchorExists: false,
            anchorProtected: false,
            formatVersion: null,
            databaseId: null,
            keySlotId: null,
          },
          warnings: ["database revision anchor is missing", "database revision anchor is missing"],
          keyWarnings: ["database revision anchor is missing"],
        })}
      />,
    )
    expect(await screen.findByText("Protection matrix")).toBeInTheDocument()
    expect(screen.getAllByText("Unprotected").length).toBeGreaterThan(0)
    expect(screen.getAllByText("Unknown").length).toBeGreaterThan(0)
    expect(screen.getAllByText("Missing").length).toBeGreaterThan(0)
    expect(screen.getAllByText("Unreadable").length).toBeGreaterThan(0)
    expect(screen.queryByText(/null/)).not.toBeInTheDocument()
    expect(screen.getByText("Not yet verified this session")).toBeInTheDocument()
    expect(screen.getAllByText("database revision anchor is missing")).toHaveLength(1)
    expect(screen.queryByText("Authenticated verification completed")).not.toBeInTheDocument()

    const writeText = vi.fn(async () => undefined)
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    })
    await user.click(screen.getByRole("button", { name: "Copy Key file path" }))
    expect(writeText).toHaveBeenCalledWith(key.keyFile)
    expect(await screen.findByRole("button", { name: "Key file path copied" })).toBeInTheDocument()
  })

  it("records an authenticated session verification only after a verified result", async () => {
    const service = serviceMock()
    const user = userEvent.setup()
    render(<SecurityScreen service={service} />)
    await user.click(await screen.findByRole("button", { name: "Verify integrity" }))
    await user.type(screen.getByLabelText("Owner key passphrase"), "correct horse passphrase")
    await user.click(screen.getAllByRole("button", { name: "Verify integrity" }).at(-1)!)
    expect(await screen.findByText("Authenticated verification completed")).toBeInTheDocument()
    expect(screen.getByText("Verified this session")).toBeInTheDocument()
    expect(document.body.textContent).toContain("Catalog: verified")
  })

  it("explains an inspection without owner-key status and retries", async () => {
    const service = serviceMock()
    vi.mocked(service.inspect).mockResolvedValueOnce({ status: { key: null } } as never)
    const user = userEvent.setup()
    render(<SecurityScreen service={service} />)

    expect(await screen.findByText(/did not include owner-key status/)).toBeInTheDocument()
    expect(screen.queryByText("Owner key")).not.toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByText("Owner key")).toBeInTheDocument()
  })

  it("sends verify passphrases only through the typed operation request", async () => {
    const service = serviceMock()
    const user = userEvent.setup()
    render(<SecurityScreen service={service} />)
    await user.click(await screen.findByRole("button", { name: "Verify integrity" }))
    await user.type(screen.getByLabelText("Owner key passphrase"), "correct horse passphrase")
    await user.click(screen.getAllByRole("button", { name: "Verify integrity" }).at(-1)!)
    await waitFor(() => expect(service.verify).toHaveBeenCalledWith({
      context: {},
      passphrase: "correct horse passphrase",
    }))
    expect(await screen.findByText("Integrity verified")).toBeInTheDocument()
    expect(screen.getByLabelText("Owner key passphrase")).toHaveValue("")
    expect(localStorage.getItem("correct horse passphrase")).toBeNull()
    expect(sessionStorage.getItem("correct horse passphrase")).toBeNull()
  })

  it("shows explicit broad-access warnings before share-key creation", async () => {
    const user = userEvent.setup()
    render(<SecurityScreen service={serviceMock()} />)
    await user.click(await screen.findByRole("button", { name: "Create share key" }))
    expect(await screen.findByText("Broad access warning")).toBeInTheDocument()
    expect(screen.getByText(/not fine-grained, not per-credential revocable/i)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Create share key" })).toBeDisabled()
  })
})
