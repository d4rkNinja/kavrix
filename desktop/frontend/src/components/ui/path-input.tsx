import { useState } from "react"
import { FolderOpen, X } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { cn } from "@/lib/utils"

/**
 * Shared path field: manual entry remains available for portability and
 * power users, while the native picker is the primary assisted input. The
 * picker callback is injected by the feature shell so this component stays
 * presentation-only and never invokes IPC or business services directly.
 */
export function PathInput({
  id,
  value,
  onChange,
  onBrowse,
  disabled,
  placeholder,
  browseLabel = "Browse…",
  clearable = false,
  className,
  inputClassName,
  ariaInvalid,
  ariaDescribedBy,
  maxLength = 4096,
}: {
  id?: string
  value: string
  onChange(path: string): void
  /** Returns a picked absolute path, or null when cancelled/unavailable. */
  onBrowse?: () => Promise<string | null>
  disabled?: boolean
  placeholder?: string
  browseLabel?: string
  clearable?: boolean
  className?: string
  inputClassName?: string
  ariaInvalid?: boolean
  ariaDescribedBy?: string
  maxLength?: number
}) {
  const [picking, setPicking] = useState(false)

  async function browse() {
    if (!onBrowse || picking) return
    setPicking(true)
    try {
      const picked = await onBrowse()
      if (picked) onChange(picked)
    } catch {
      // Native picker failure is non-destructive; manual entry remains available.
    } finally {
      setPicking(false)
    }
  }

  return (
    <div className={cn("flex min-w-0 items-center gap-2", className)}>
      <Input
        id={id}
        value={value}
        disabled={disabled || picking}
        placeholder={placeholder}
        aria-invalid={ariaInvalid}
        aria-describedby={ariaDescribedBy}
        className={cn("min-w-0 flex-1 font-mono text-xs", inputClassName)}
        autoComplete="off"
        spellCheck={false}
        maxLength={maxLength}
        onChange={(event) => onChange(event.target.value)}
      />
      {onBrowse ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled || picking}
          onClick={() => void browse()}
        >
          <FolderOpen aria-hidden="true" />
          {picking ? "Choosing…" : browseLabel}
        </Button>
      ) : null}
      {clearable && value ? (
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label="Clear path"
          disabled={disabled || picking}
          onClick={() => onChange("")}
        >
          <X aria-hidden="true" />
        </Button>
      ) : null}
    </div>
  )
}
