import { useState, type FormEvent } from "react"
import { ChevronDown, Eye, EyeOff } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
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
import { LockMatrix } from "@/components/matrix/matrix"
import { shortId } from "@/features/dashboard/shared/format"
import type { CredentialAccessStatus } from "../contracts"
import { CredentialServiceError, type CredentialService } from "../service"

export function UnlockScreen({
  service,
  vaultId,
  storageKind,
  storageLocation,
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
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [authFailures, setAuthFailures] = useState(0)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const status = await service.unlock({
        passphrase,
        ...(vaultId ? { vaultId } : {}),
        ...(mongoUri.trim().length > 0 ? { mongoUri } : {}),
      })
      setPassphrase("")
      setMongoUri("")
      onUnlocked(status)
    } catch (cause) {
      const isAuthFailure =
        cause instanceof CredentialServiceError && cause.category === "authentication"
      if (isAuthFailure) setAuthFailures((count) => count + 1)
      setError(
        isAuthFailure
          ? "Unlock failed. Check the passphrase and try again."
          : cause instanceof Error
            ? cause.message
            : "Unlock failed.",
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="h-full overflow-x-clip overflow-y-auto">
      <div className="flex min-h-full items-center justify-center px-6 py-10">
        <div className="w-full max-w-sm">
          <header className="mb-6 space-y-2">
            <div className="flex items-center gap-4" aria-hidden="true">
              <LockMatrix />
              <p className="font-display text-4xl leading-none font-medium tracking-wide">
                Kavrix
              </p>
            </div>
            <h1 className="text-xl font-semibold tracking-tight">Unlock vault</h1>
            <p className="text-sm leading-5 text-muted-foreground">
              {vaultId
                ? "Enter the master passphrase for the selected vault. Access stays scoped to it until you lock or switch."
                : "Enter the master passphrase to unlock credential access for this session."}
            </p>
            {vaultId ? (
              <p
                className="font-technical pt-1 text-xs break-all text-muted-foreground"
                title={`Vault ID: ${vaultId}`}
              >
                Vault {shortId(vaultId)}
              </p>
            ) : null}
            {storageLocation ? (
              <p
                className="font-technical pt-1 text-xs break-all text-muted-foreground"
                title={storageLocation}
              >
                Stored vault: {storageLocation}
                {storageKind === "mongodb" ? " (remote database)" : ""}
              </p>
            ) : (
              <p className="pt-1 text-xs leading-5 text-muted-foreground">
                This unlocks the vault stored on this computer. If the
                passphrase does not work, use the options below the form.
              </p>
            )}
          </header>
          <form onSubmit={submit} className="grid gap-4">
            <div className="grid gap-1.5">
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
                <div className="grid gap-1.5">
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
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
            <Button type="submit" disabled={busy || passphrase.length === 0}>
              {busy ? (
                <>
                  <Spinner className="motion-reduce:animate-none" /> Unlocking…
                </>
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
                >
                  Forgot master passphrase?
                </Button>
              </div>
            ) : null}
          </form>
          {onStartOver ? (
            <div className="mt-6 border-t pt-4">
              <p className="text-xs leading-5 text-muted-foreground">
                {authFailures > 0
                  ? "Still locked out? The vault above keeps its own passphrase. "
                  : "Not your vault, or you don't remember its passphrase? "}
                You can set up a new vault instead. Setup never overwrites
                the stored vault above; it stays on disk until you remove it
                yourself in Settings.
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
      </div>
    </div>
  )
}
