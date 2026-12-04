import { useState } from "react"
import { ChevronDown, FolderOpen } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { FieldDescription, FieldError } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { describedBy } from "@/lib/utils"
import { sanitizeDisplayText } from "../contracts/validation"
import { OnboardingTooltip } from "./OnboardingTooltip"

/**
 * Protected artifact location field. The common path is a safe automatic
 * default chosen by the backend: it is shown read-only with a file picker, and
 * manual path entry stays available but collapsed under an explicit advanced
 * disclosure. Validation issues force the disclosure open so inline feedback
 * is never hidden.
 */
export function ArtifactPathField({
  inputId,
  label,
  tooltipContent,
  value,
  placeholder,
  disabled = false,
  error = null,
  pickerMessage = null,
  onChange,
  onPickFile,
}: {
  /** Id of the manual path input; help/error ids derive as `${inputId}-help|error`. */
  inputId: string
  label: string
  tooltipContent?: string
  value: string
  placeholder?: string
  disabled?: boolean
  error?: string | null
  pickerMessage?: string | null
  onChange: (value: string) => void
  onPickFile: () => Promise<void>
}) {
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const helpId = `${inputId}-help`
  const errorId = `${inputId}-error`
  const hasIssue = error !== null
  const open = advancedOpen || hasIssue || pickerMessage !== null
  const trimmed = value.trim()

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center gap-1">
        <Label htmlFor={inputId}>{label}</Label>
        {tooltipContent ? (
          <OnboardingTooltip label={`About ${label}`} content={tooltipContent} />
        ) : null}
      </div>

      <div className="flex items-center gap-3 rounded-lg border bg-muted/40 px-3 py-2.5">
        <FolderOpen className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <p className="min-w-0 flex-1 truncate font-mono text-xs text-foreground">
          {trimmed.length > 0 ? sanitizeDisplayText(trimmed, 240) : "No location chosen yet"}
        </p>
        {trimmed.length > 0 ? <Badge variant="secondary">Automatic</Badge> : null}
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled}
          onClick={() => {
            void onPickFile()
          }}
        >
          <FolderOpen aria-hidden="true" />
          Choose file
        </Button>
      </div>

      <Collapsible open={open} onOpenChange={setAdvancedOpen}>
        <CollapsibleTrigger
          type="button"
          className="flex items-center gap-1 text-xs font-medium text-muted-foreground outline-none transition-colors hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 motion-reduce:transition-none"
        >
          <ChevronDown
            className={
              open
                ? "size-3.5 rotate-180 transition-transform motion-reduce:transition-none"
                : "size-3.5 transition-transform motion-reduce:transition-none"
            }
            aria-hidden="true"
          />
          Advanced: enter a custom path
        </CollapsibleTrigger>
        <CollapsibleContent className="pt-2">
          <Input
            id={inputId}
            value={value}
            onChange={(event) => onChange(event.target.value)}
            placeholder={placeholder}
            disabled={disabled}
            aria-invalid={hasIssue ? true : undefined}
            aria-describedby={describedBy(
              helpId,
              hasIssue ? errorId : null,
            )}
            autoComplete="off"
          />
          <FieldDescription id={helpId} className="mt-1.5">
            Kavrix selects a safe protected location automatically. Only change
            it if you need a specific destination — conflicts and permissions
            are checked by the backend before anything is written.
          </FieldDescription>
          {hasIssue ? (
            <FieldError id={errorId} className="mt-1.5">
              {error}
            </FieldError>
          ) : null}
          {pickerMessage ? (
            <p className="mt-1.5 text-sm text-muted-foreground" role="status">
              {pickerMessage}
            </p>
          ) : null}
        </CollapsibleContent>
      </Collapsible>
    </div>
  )
}
