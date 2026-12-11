import { useState } from "react"
import { Eye, EyeOff, RefreshCw, Sparkles } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogScroll,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from "@/components/ui/input-group"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type { OnboardingService } from "../service"

const REFERENCE_PATTERN = /^[A-Za-z0-9]{8}$/

/**
 * Generates a passphrase from one memorable 8-character reference word.
 *
 * The word is only a memory aid: the Kavrix backend surrounds it with
 * cryptographically random characters, including symbols, and returns the
 * result for this transient dialog. Nothing is persisted here; the caller
 * decides whether to fill the form fields.
 */
export function PassphraseGeneratorDialog({
  service,
  title,
  description,
  length,
  onClose,
  onUse,
}: {
  service: OnboardingService
  title: string
  description: string
  /** Total generated length; the backend enforces its own floor. */
  length: number
  onClose: () => void
  onUse: (passphrase: string) => void
}) {
  const [reference, setReference] = useState("")
  const [generated, setGenerated] = useState<string | null>(null)
  const [visible, setVisible] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const referenceValid = REFERENCE_PATTERN.test(reference)

  async function generate(): Promise<void> {
    if (!referenceValid) {
      return
    }
    setBusy(true)
    setError(null)
    try {
      const result = await service.generatePassphrase({ reference, length })
      setGenerated(result.passphrase)
      setVisible(true)
    } catch (cause) {
      setGenerated(null)
      setError(
        cause instanceof Error
          ? cause.message
          : "The passphrase could not be generated.",
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) {
          onClose()
        }
      }}
    >
      <DialogContent size="md" framed>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>

        <DialogScroll className="grid gap-4">
          <div className="grid gap-2">
            <Label htmlFor="passphrase-reference-word">Reference word</Label>
            <Input
              id="passphrase-reference-word"
              value={reference}
              maxLength={8}
              autoFocus
              autoComplete="off"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder="e.g. Harbor42"
              onChange={(event) =>
                setReference(
                  event.target.value.replace(/[^A-Za-z0-9]/g, "").slice(0, 8),
                )
              }
            />
            <p className="text-xs leading-5 text-muted-foreground">
              Exactly 8 letters or digits. It becomes the memorable part of a{" "}
              {length}-character passphrase; everything around it is random,
              including symbols.
            </p>
          </div>

          {generated ? (
            <div className="grid gap-2">
              <Label htmlFor="generated-passphrase">Generated passphrase</Label>
              <InputGroup>
                <InputGroupInput
                  id="generated-passphrase"
                  readOnly
                  type={visible ? "text" : "password"}
                  value={generated}
                  autoComplete="off"
                  spellCheck={false}
                />
                <InputGroupAddon align="inline-end">
                  <InputGroupButton
                    type="button"
                    size="icon-xs"
                    aria-label={
                      visible
                        ? "Hide generated passphrase"
                        : "Show generated passphrase"
                    }
                    aria-pressed={visible}
                    onClick={() => setVisible((current) => !current)}
                  >
                    {visible ? (
                      <EyeOff aria-hidden="true" />
                    ) : (
                      <Eye aria-hidden="true" />
                    )}
                  </InputGroupButton>
                </InputGroupAddon>
              </InputGroup>
              <p className="text-xs leading-5 text-muted-foreground">
                Generated in the Kavrix backend from the operating system
                random source. It is shown only in this window and is not
                saved anywhere.
              </p>
            </div>
          ) : null}

          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
        </DialogScroll>

        <DialogFooter className="sm:flex-wrap">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={!referenceValid || busy}
            onClick={() => void generate()}
          >
            <RefreshCw
              className={
                busy
                  ? "animate-spin motion-reduce:animate-none"
                  : undefined
              }
              aria-hidden="true"
            />
            {generated ? "Regenerate" : "Generate"}
          </Button>
          <Button
            type="button"
            disabled={generated === null}
            onClick={() => {
              if (generated !== null) {
                onUse(generated)
              }
            }}
          >
            <Sparkles aria-hidden="true" /> Use this passphrase
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
