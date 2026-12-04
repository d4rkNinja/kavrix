import { useEffect, useState } from "react"
import { Copy, Eye } from "lucide-react"

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import type { CredentialField, CredentialReference, RevealedFieldValue } from "../contracts"
import type { CredentialService } from "../service"

function revealedToText(revealed: RevealedFieldValue): string | null {
  switch (revealed.kind) {
    case "empty":
      return null
    case "text":
    case "secret":
      return revealed.value
    case "number":
    case "boolean":
      return String(revealed.value)
    case "texts":
    case "secrets":
    case "recoveryCodes":
      return revealed.values.join("\n")
    case "environmentMap":
      return revealed.entries.map((entry) => `${entry.key}=${entry.value.value}`).join("\n")
  }
}

function stateText(field: CredentialField): string {
  switch (field.valueState.kind) {
    case "present":
      return field.sensitive ? "••••••••" : "(set)"
    case "empty":
      return "(empty)"
    case "missing":
      return "(not set)"
    case "inapplicable":
      return "(not applicable)"
    case "unreadable":
      return "(unreadable)"
  }
}

/**
 * Masked field value with explicit reveal confirmation and clipboard copy.
 * Revealed plaintext lives only in ephemeral component state. It is hidden
 * after a short timeout and never written to browser storage.
 */
export function SensitiveValue({
  field,
  reference,
  vaultId,
  service,
  autoClearSeconds,
}: {
  field: CredentialField
  reference: CredentialReference
  vaultId?: string
  service: CredentialService
  autoClearSeconds?: number
}) {
  const [revealedText, setRevealedText] = useState<string | null>(null)
  const [revealedEmpty, setRevealedEmpty] = useState(false)
  const [confirming, setConfirming] = useState<"reveal" | "copy" | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(false)

  const canReveal = field.revealPolicy !== "never"
  const canCopy = field.copyable && field.copyPolicy !== "never"
  const needsConfirm =
    field.sensitive && (field.revealPolicy === "confirm" || field.copyPolicy === "confirm")
  const isRevealed = revealedText !== null || revealedEmpty

  useEffect(() => {
    if (!isRevealed) {
      return
    }
    const timeout = window.setTimeout(() => {
      setRevealedText(null)
      setRevealedEmpty(false)
    }, 30_000)
    return () => window.clearTimeout(timeout)
  }, [isRevealed])

  useEffect(
    () => () => {
      setRevealedText(null)
      setRevealedEmpty(false)
    },
    [],
  )

  async function reveal() {
    setBusy(true)
    setError(null)
    try {
      const value = await service.revealField({
        vaultId,
        reference,
        fieldKey: field.key,
        confirmed: true,
      })
      const text = revealedToText(value)
      setRevealedText(text)
      setRevealedEmpty(value.kind === "empty")
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Reveal failed.")
    } finally {
      setBusy(false)
    }
  }

  async function copy() {
    setBusy(true)
    setError(null)
    try {
      await service.copyField({
        vaultId,
        reference,
        fieldKey: field.key,
        confirmed: true,
        autoClearSeconds,
      })
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Copy failed.")
    } finally {
      setBusy(false)
    }
  }

  function request(action: "reveal" | "copy") {
    if (needsConfirm) {
      setConfirming(action)
    } else if (action === "reveal") {
      void reveal()
    } else {
      void copy()
    }
  }

  function hide() {
    setRevealedText(null)
    setRevealedEmpty(false)
  }

  const shown = isRevealed ? (revealedEmpty ? "(empty)" : revealedText) : stateText(field)

  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <span className="max-w-64 truncate whitespace-pre-wrap font-mono text-sm">{shown}</span>
      {canReveal ? (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={busy}
          onClick={() => (isRevealed ? hide() : request("reveal"))}
          title={isRevealed ? "Hide value" : "Reveal value"}
        >
          <Eye className="size-4" />
          <span className="sr-only">{isRevealed ? "Hide" : "Reveal"}</span>
        </Button>
      ) : null}
      {canCopy ? (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={busy}
          onClick={() => request("copy")}
          title="Copy to clipboard (clears automatically)"
        >
          <Copy className="size-4" />
          <span className="sr-only">Copy</span>
        </Button>
      ) : null}
      {copied ? <span className="text-xs text-muted-foreground">Copied</span> : null}
      {error ? <span className="max-w-72 text-xs text-destructive">{error}</span> : null}
      <AlertDialog
        open={confirming !== null}
        onOpenChange={(open) => !open && setConfirming(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {confirming === "reveal" ? "Reveal sensitive value?" : "Copy sensitive value?"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {confirming === "reveal"
                ? "The plaintext value will be shown on screen temporarily. Make sure no one can see your display."
                : `The plaintext value will be placed on the system clipboard${autoClearSeconds ? ` and cleared after ${autoClearSeconds} seconds` : ""}.`}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                const action = confirming
                setConfirming(null)
                if (action === "reveal") {
                  void reveal()
                } else {
                  void copy()
                }
              }}
            >
              Confirm
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
