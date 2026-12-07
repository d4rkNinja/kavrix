import { useEffect, useState } from "react"
import { Copy, Eye } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useClearOnWindowChange } from "@/hooks/use-clear-on-window-change"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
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
  function needsConfirm(action: "reveal" | "copy") {
    if (!field.sensitive) return false
    return (action === "reveal" ? field.revealPolicy : field.copyPolicy) === "confirm"
  }
  const isRevealed = revealedText !== null || revealedEmpty

  useEffect(() => {
    if (!isRevealed) {
      return
    }
    const timeout = window.setTimeout(() => {
      setRevealedText(null)
      setRevealedEmpty(false)
    }, Math.max(1, autoClearSeconds ?? 30) * 1000)
    return () => window.clearTimeout(timeout)
  }, [isRevealed, revealedText, revealedEmpty, autoClearSeconds])

  useEffect(
    () => () => {
      setRevealedText(null)
      setRevealedEmpty(false)
    },
    [],
  )

  useEffect(() => {
    if (!copied) {
      return
    }
    const timeout = window.setTimeout(() => setCopied(false), 2000)
    return () => window.clearTimeout(timeout)
  }, [copied])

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
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Copy failed.")
    } finally {
      setBusy(false)
    }
  }

  function request(action: "reveal" | "copy") {
    if (needsConfirm(action)) {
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

  // A resize, focus loss, or tab hide must not leave plaintext on screen.
  useClearOnWindowChange(hide)

  const shown = isRevealed ? (revealedEmpty ? "(empty)" : revealedText) : stateText(field)

  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
      <span className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-sm">
        {shown}
      </span>
      {canReveal ? (
        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                disabled={busy}
                onClick={() => (isRevealed ? hide() : request("reveal"))}
                aria-label={isRevealed ? "Hide value" : "Reveal value"}
              />
            }
          >
            <Eye className="size-4" aria-hidden="true" />
          </TooltipTrigger>
          <TooltipContent>{isRevealed ? "Hide value" : "Reveal value"}</TooltipContent>
        </Tooltip>
      ) : null}
      {canCopy ? (
        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                disabled={busy}
                onClick={() => request("copy")}
                aria-label="Copy value"
              />
            }
          >
            <Copy className="size-4" aria-hidden="true" />
          </TooltipTrigger>
          <TooltipContent>Copy to clipboard (clears automatically)</TooltipContent>
        </Tooltip>
      ) : null}
      {copied ? (
        <span className="text-xs text-muted-foreground" role="status">
          Copied
        </span>
      ) : null}
      {error ? <span className="max-w-72 text-xs text-destructive">{error}</span> : null}
      <Dialog
        open={confirming !== null}
        onOpenChange={(open) => !open && setConfirming(null)}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              {confirming === "reveal" ? "Reveal sensitive value?" : "Copy sensitive value?"}
            </DialogTitle>
            <DialogDescription>
              {confirming === "reveal"
                ? "The plaintext value will be shown on screen temporarily. Make sure no one can see your display."
                : `The plaintext value will be placed on the system clipboard${autoClearSeconds ? ` and cleared after ${autoClearSeconds} seconds` : ""}.`}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setConfirming(null)}>
              Cancel
            </Button>
            <Button
              type="button"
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
              {confirming === "reveal" ? "Reveal value" : "Copy value"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
