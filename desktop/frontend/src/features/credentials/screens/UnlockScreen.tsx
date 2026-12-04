import { useState, type FormEvent } from "react"
import { Lock } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type { CredentialAccessStatus } from "../contracts"
import { CredentialServiceError, type CredentialService } from "../service"

export function UnlockScreen({
  service,
  vaultId,
  onUnlocked,
}: {
  service: CredentialService
  /** Vault selected for this unlock; credential operations stay scoped to it. */
  vaultId?: string
  onUnlocked: (status: CredentialAccessStatus) => void
}) {
  const [passphrase, setPassphrase] = useState("")
  const [mongoUri, setMongoUri] = useState("")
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
            <div className="grid gap-1.5">
              <Label htmlFor="unlock-mongo-uri">
                MongoDB URI (only if the vault uses MongoDB)
              </Label>
              <Input
                id="unlock-mongo-uri"
                type="password"
                value={mongoUri}
                onChange={(event) => setMongoUri(event.target.value)}
                autoComplete="off"
                placeholder="Optional"
              />
            </div>
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
            <Button type="submit" disabled={busy || passphrase.length === 0}>
              {busy ? "Unlocking…" : "Unlock"}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  )
}
