import { useState } from "react"
import { Check, Copy } from "lucide-react"

import { Button } from "@/components/ui/button"
import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"

/**
 * Read-only command preview with full wrapping and an explicit copy action.
 * It is presentation only: the run request carries structured argv.
 */
export function CommandPreview({
  command,
  label = "CLI command",
}: {
  command: string
  label?: string
}) {
  const [copied, setCopied] = useState(false)
  const clipboardAvailable = typeof navigator !== "undefined" && Boolean(navigator.clipboard)

  async function copy() {
    if (!clipboardAvailable) return
    try {
      await navigator.clipboard.writeText(command)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      setCopied(false)
    }
  }

  return (
    <div className="grid gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium">{label}</span>
        {clipboardAvailable ? (
          <Button type="button" variant="ghost" size="xs" onClick={() => void copy()}>
            {copied ? <Check /> : <Copy />} {copied ? "Copied" : "Copy"}
          </Button>
        ) : null}
      </div>
      <pre className="max-h-40 overflow-x-clip overflow-y-auto rounded-lg bg-muted p-2 font-mono text-xs break-all whitespace-pre-wrap">
        {sanitizeDisplayText(command, 4096)}
      </pre>
      <p className="text-xs text-muted-foreground">
        Preview only. Execution sends the executable and arguments as an argv array without a shell.
      </p>
    </div>
  )
}
