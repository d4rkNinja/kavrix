import { useEffect, useRef, useState, type FormEvent } from "react"
import { ChevronDown, Eye, EyeOff, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import { Label } from "@/components/ui/label"
import { Spinner } from "@/components/ui/spinner"
import { EncryptedMatrixField } from "@/components/matrix/encrypted-matrix-field"
import { LockMatrix, type LockMatrixState } from "@/components/matrix/matrix"
import { APP_VERSION_LABEL } from "@/lib/app-version"
import { shortId } from "@/features/dashboard/shared/format"
import type { CredentialAccessStatus } from "../contracts"
import { CredentialServiceError, type CredentialService } from "../service"

type UnlockPhase = "idle" | "processing" | "success" | "error"

/** Per the engine contract: success only once Rust reports an unlocked
 * session with all three routing ids present, never on promise resolution
 * alone. */
function isConfirmedUnlock(status: CredentialAccessStatus): boolean {
  return (
    status.locked === false &&
    Boolean(status.profileId) &&
    Boolean(status.databaseId) &&
    Boolean(status.vaultId)
  )
}

export function UnlockScreen({
  service,
  vaultId,
  storageKind,
  storageLocation,
  storageFilePresent,
  keyFilePresent,
  onUnlocked,
  onForgotPassphrase,
  onStartOver,
}: {
  service: CredentialService
  /** Vault selected for this unlock; credential operations stay scoped to it. */
  vaultId?: string
  /** "local" | "mongodb" for the stored profile this unlock targets. */
  storageKind?: string
  /**
   * Non-secret stored location (local data-file path, or database/collection).
   * Shown so the user can tell which vault on disk this unlock belongs to.
   */
  storageLocation?: string
  /**
   * Engine-verified presence of the local storage file. `false` means the
   * profile points at a file absent on this computer; the screen must not
   * claim a stored vault exists and must block submit.
   */
  storageFilePresent?: boolean
  /**
   * Engine-verified presence of the owner key file. `false` blocks submit
   * until the key file is restored.
   */
  keyFilePresent?: boolean
  onUnlocked: (status: CredentialAccessStatus) => void
  /** Opens the recovery-based master passphrase reset flow when provided. */
  onForgotPassphrase?: () => void
  /**
   * Routes to setup for a new profile when the stored vault cannot be opened
   * (lost passphrase, or data left by an older installation). Setup itself
   * refuses to overwrite the existing profile; discarding old data stays a
   * separate, explicit decision there.
   */
  onStartOver?: () => void
}) {
  const [passphrase, setPassphrase] = useState("")
  const [showPassphrase, setShowPassphrase] = useState(false)
  const [mongoUri, setMongoUri] = useState("")
  const [showConnection, setShowConnection] = useState(false)
  const [phase, setPhase] = useState<UnlockPhase>("idle")
  const [error, setError] = useState<string | null>(null)
  const [authFailures, setAuthFailures] = useState(0)
  const successTimer = useRef<number | null>(null)

  useEffect(
    () => () => {
      if (successTimer.current !== null) window.clearTimeout(successTimer.current)
    },
    [],
  )

  const busy = phase === "processing" || phase === "success"
  const storageMissing = storageFilePresent === false
  const keyMissing = keyFilePresent === false && !storageMissing
  const missingFile = storageMissing || keyFilePresent === false
  const lockState: LockMatrixState =
    phase === "success"
      ? "success"
      : phase === "processing"
        ? "processing"
        : phase === "error"
          ? "error"
          : "idle"

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (busy) return
    setPhase("processing")
    setError(null)
    try {
      const status = await service.unlock({
        passphrase,
        ...(vaultId ? { vaultId } : {}),
        ...(mongoUri.trim().length > 0 ? { mongoUri } : {}),
      })
      if (!isConfirmedUnlock(status)) {
        setPhase("error")
        setError("Unlock did not complete. The vault is still locked, so nothing was opened.")
        return
      }
      // Success is visible only because Rust confirmed the unlock. The
      // secret fields are cleared before the beat, so no passphrase lingers
      // on screen while the mark settles.
      setPassphrase("")
      setMongoUri("")
      setPhase("success")
      successTimer.current = window.setTimeout(() => onUnlocked(status), 420)
    } catch (cause) {
      const isAuthFailure =
        cause instanceof CredentialServiceError && cause.category === "authentication"
      const isAmbiguous =
        cause instanceof CredentialServiceError && cause.category === "ambiguous"
      const isNotFound =
        cause instanceof CredentialServiceError && cause.category === "not-found"
      if (isAuthFailure) setAuthFailures((count) => count + 1)
      setPhase("error")
      setError(
        isAuthFailure
          ? "Incorrect passphrase. The vault stays locked; check the passphrase and try again."
          : isAmbiguous
            ? "More than one vault exists and no default is set, so the target vault is ambiguous. Open vault settings from setup can fix this; the vault was not opened."
            : isNotFound
              ? "The stored vault or owner key file could not be found on this device."
              : cause instanceof Error
                ? cause.message
                : "Unlock failed.",
      )
    }
  }

  return (
    <div className="relative h-full overflow-x-clip overflow-y-auto">
      <EncryptedMatrixField />
      <div className="relative flex min-h-full flex-col px-6 py-10">
        <div className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center">
          <header className="mb-8 space-y-3">
            <div className="flex items-center gap-4" aria-hidden="true">
              <LockMatrix state={lockState} />
              <p className="font-display text-4xl leading-none font-medium tracking-wide">
                Kavrix
              </p>
            </div>
            <h1 className="text-3xl font-semibold tracking-tight">Unlock vault</h1>
            <p className="text-sm leading-6 text-muted-foreground">
              {vaultId
                ? "Enter the master passphrase for the selected vault. Access stays scoped to it until you lock or switch."
                : "Enter the master passphrase to unlock credential access for this session."}
            </p>
            <p role="status" aria-live="polite" className="sr-only">
              {phase === "processing"
                ? "Unlocking. The engine is verifying the passphrase."
                : phase === "success"
                  ? "Vault unlocked."
                  : phase === "error"
                    ? "Unlock failed. The vault is still locked."
                    : ""}
            </p>
            {vaultId ? (
              <p
                className="font-technical pt-1 text-xs break-all text-muted-foreground"
                title={`Vault ID: ${vaultId}`}
              >
                Vault {shortId(vaultId)}
              </p>
            ) : null}
            {storageMissing ? (
              <Alert variant="destructive">
                <TriangleAlert aria-hidden="true" />
                <AlertTitle>Vault file not found</AlertTitle>
                <AlertDescription>
                  {storageLocation ? (
                    <>
                      This device has a profile pointing at{" "}
                      <span className="break-all">{storageLocation}</span>, but
                      that file is not on this computer, so there is no vault
                      here to unlock. Restore the file, or set up or register
                      a vault instead.
                    </>
                  ) : (
                    <>
                      This device has a profile, but its vault file is not on
                      this computer, so there is no vault here to unlock.
                      Restore the file, or set up or register a vault instead.
                    </>
                  )}
                </AlertDescription>
              </Alert>
            ) : keyMissing ? (
              <Alert variant="destructive">
                <TriangleAlert aria-hidden="true" />
                <AlertTitle>Owner key file not found</AlertTitle>
                <AlertDescription>
                  The owner key file needed to unlock this vault is missing
                  from this computer. Unlock cannot proceed until it is
                  restored.
                </AlertDescription>
              </Alert>
            ) : null}
            {!storageMissing && storageLocation ? (
              <p
                className="font-technical pt-1 text-xs break-all text-muted-foreground"
                title={storageLocation}
              >
                Stored vault: {storageLocation}
                {storageKind === "mongodb" ? " (remote database)" : ""}
              </p>
            ) : !storageMissing && !keyMissing ? (
              <p className="pt-1 text-xs leading-5 text-muted-foreground">
                This unlocks the vault stored on this computer. If the
                passphrase does not work, use the options below the form.
              </p>
            ) : null}
          </header>
          <form onSubmit={submit} className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="unlock-passphrase">Master passphrase</Label>
              <InputGroup>
                <InputGroupInput
                  id="unlock-passphrase"
                  type={showPassphrase ? "text" : "password"}
                  value={passphrase}
                  onChange={(event) => setPassphrase(event.target.value)}
                  autoComplete="current-password"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  autoFocus
                  required
                  disabled={busy}
                  aria-invalid={phase === "error" || undefined}
                />
                <InputGroupAddon align="inline-end">
                  <InputGroupButton
                    type="button"
                    size="icon-xs"
                    aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
                    aria-pressed={showPassphrase}
                    disabled={busy}
                    onClick={() => setShowPassphrase((current) => !current)}
                  >
                    {showPassphrase ? (
                      <EyeOff aria-hidden="true" />
                    ) : (
                      <Eye aria-hidden="true" />
                    )}
                  </InputGroupButton>
                </InputGroupAddon>
              </InputGroup>
            </div>

            <Collapsible open={showConnection} onOpenChange={setShowConnection}>
              <CollapsibleTrigger
                type="button"
                className="border-t py-3 text-muted-foreground hover:bg-transparent hover:text-foreground"
                disabled={busy}
              >
                <span>Advanced: remote database connection</span>
                <ChevronDown
                  className={
                    showConnection
                      ? "size-4 rotate-180 transition-transform motion-reduce:transition-none"
                      : "size-4 transition-transform motion-reduce:transition-none"
                  }
                  aria-hidden="true"
                />
              </CollapsibleTrigger>
              <CollapsibleContent className="pt-3">
                <div className="grid gap-2">
                  <Label htmlFor="unlock-mongo-uri">
                    Connection URI (only if your vault uses remote storage)
                  </Label>
                  <Input
                    id="unlock-mongo-uri"
                    type="password"
                    value={mongoUri}
                    onChange={(event) => setMongoUri(event.target.value)}
                    autoComplete="off"
                    placeholder="Optional"
                    disabled={busy}
                  />
                  <p className="text-xs leading-5 text-muted-foreground">
                    Needed only for vaults stored in a remote database. It is
                    used once to unlock and never saved.
                  </p>
                </div>
              </CollapsibleContent>
            </Collapsible>

            {error ? (
              <Alert variant="destructive">
                <TriangleAlert aria-hidden="true" />
                <AlertTitle>Unlock failed</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
            <Button
              type="submit"
              disabled={busy || missingFile || passphrase.length === 0}
            >
              {phase === "processing" ? (
                <>
                  <Spinner className="motion-reduce:animate-none" /> Unlocking…
                </>
              ) : phase === "success" ? (
                "Unlocked"
              ) : (
                "Unlock"
              )}
            </Button>
            {onForgotPassphrase ? (
              <div className="text-center">
                <Button
                  type="button"
                  variant="link"
                  size="sm"
                  className="text-muted-foreground"
                  onClick={onForgotPassphrase}
                  disabled={busy}
                >
                  Forgot master passphrase?
                </Button>
              </div>
            ) : null}
          </form>
          {onStartOver ? (
            <div className="mt-8 border-t pt-5">
              <p className="text-xs leading-5 text-muted-foreground">
                {authFailures > 0
                  ? "Still locked out? The vault above keeps its own passphrase. "
                  : "Not your vault, or you don't remember its passphrase? "}
                {missingFile
                  ? "You can set up or register a vault instead. There is no vault file on this computer to overwrite."
                  : "You can set up a new vault instead. Setup never overwrites the stored vault above; it stays on disk until you remove it yourself in Settings."}
              </p>
              <div className="mt-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onClick={onStartOver}
                >
                  Set up a new vault instead
                </Button>
              </div>
            </div>
          ) : null}
        </div>
        <footer className="mx-auto mt-10 flex w-full max-w-md flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
          <span>Locked</span>
          <span aria-hidden="true">·</span>
          <span>{storageKind === "mongodb" ? "Remote database" : "On this device"}</span>
          <span aria-hidden="true">·</span>
          <span className="font-technical">{APP_VERSION_LABEL}</span>
          <span aria-hidden="true">·</span>
          <span>Encrypted locally</span>
        </footer>
      </div>
    </div>
  )
}
