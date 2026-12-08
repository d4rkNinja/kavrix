import { useState, type FormEvent } from "react"
import { ChevronDown } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Spinner } from "@/components/ui/spinner"
import { LockMatrix } from "@/components/matrix/matrix"
import { shortId } from "@/features/dashboard/shared/format"
import type { CredentialAccessStatus } from "../contracts"
import { CredentialServiceError, type CredentialService } from "../service"

export function UnlockScreen({
  service,
  vaultId,
  onUnlocked,
  onForgotPassphrase,
}: {
  service: CredentialService
  /** Vault selected for this unlock; credential operations stay scoped to it. */
  vaultId?: string
  onUnlocked: (status: CredentialAccessStatus) => void
  /** Opens the recovery-based master passphrase reset flow when provided. */
  onForgotPassphrase?: () => void
}) {
  const [passphrase, setPassphrase] = useState("")
  const [mongoUri, setMongoUri] = useState("")
  const [showConnection, setShowConnection] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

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
      setError(
        cause instanceof CredentialServiceError && cause.category === "authentication"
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
    <div className="h-full overflow-y-auto">
      <div className="flex min-h-full items-center justify-center px-6 py-10">
        <div className="w-full max-w-sm">
          <header className="mb-6 space-y-2">
            <div className="flex items-center gap-4" aria-hidden="true">
              <LockMatrix />
              <p className="font-display text-4xl leading-none font-medium tracking-wide uppercase">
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
          </header>
          <form onSubmit={submit} className="grid gap-4">
            <div className="grid gap-1.5">
              <Label htmlFor="unlock-passphrase">Master passphrase</Label>
              <Input
                id="unlock-passphrase"
                type="password"
                value={passphrase}
                onChange={(event) => setPassphrase(event.target.value)}
                autoComplete="current-password"
                autoFocus
                required
              />
            </div>

            <Collapsible open={showConnection} onOpenChange={setShowConnection}>
              <CollapsibleTrigger
                type="button"
                className="flex w-full cursor-pointer items-center justify-between border-t py-3 text-left text-sm font-medium text-muted-foreground transition-colors outline-none hover:bg-hover hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 motion-reduce:transition-none"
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
        </div>
      </div>
    </div>
  )
}
