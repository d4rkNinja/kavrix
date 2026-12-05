import { useState, type FormEvent } from "react"
import { ChevronDown, Lock } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Spinner } from "@/components/ui/spinner"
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
    <div className="flex min-h-svh items-center justify-center p-6">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Lock className="size-4" /> Unlock vault
          </CardTitle>
          <CardDescription>
            {vaultId
              ? "Enter the master passphrase to unlock the selected vault. Credential operations stay scoped to this vault until you lock or switch again."
              : "Enter the master passphrase to unlock credential access for this session."}
          </CardDescription>
          {vaultId ? (
            <p className="font-mono text-xs text-muted-foreground">vault: {vaultId}</p>
          ) : null}
        </CardHeader>
        <CardContent>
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
                className="flex w-full items-center justify-between rounded-lg border px-3 py-2 text-left text-sm font-medium text-muted-foreground transition-colors outline-none hover:bg-muted hover:text-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 motion-reduce:transition-none"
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
        </CardContent>
      </Card>
    </div>
  )
}
