import { useCallback, useEffect, useState } from "react"
import { KeyRound } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command"
import { Label } from "@/components/ui/label"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import type { CredentialField, CredentialSummary } from "@/features/credentials/contracts"
import type { CredentialService } from "@/features/credentials/service"

export interface CredentialReferenceSelection {
  credentialId?: string
  fieldKey?: string
  credentialName?: string
  fieldLabel?: string
}

/**
 * Searchable credential + field picker built on the existing credential
 * service. Only credential metadata and field schemas are read; no field
 * value is ever requested or stored in selection state.
 */
export function CredentialReferencePicker({
  service,
  selection,
  onChange,
  disabled,
}: {
  service: CredentialService
  selection: CredentialReferenceSelection
  onChange: (next: CredentialReferenceSelection) => void
  disabled?: boolean
}) {
  const [open, setOpen] = useState(false)
  const [credentials, setCredentials] = useState<CredentialSummary[]>([])
  const [credentialsTotal, setCredentialsTotal] = useState(0)
  const [fields, setFields] = useState<CredentialField[]>([])
  const [loading, setLoading] = useState(false)
  const [fieldsLoading, setFieldsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const loadCredentials = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const page = await service.list({ limit: 100, sort: "name", direction: "ascending" })
      setCredentials(page.items)
      setCredentialsTotal(page.total)
    } catch (cause) {
      setCredentials([])
      setError(cause instanceof Error ? cause.message : "Credentials could not be loaded.")
    } finally {
      setLoading(false)
    }
  }, [service])

  useEffect(() => {
    if (open) void loadCredentials()
  }, [open, loadCredentials])

  useEffect(() => {
    const credentialId = selection.credentialId
    if (!credentialId) {
      setFields([])
      return
    }
    let cancelled = false
    setFieldsLoading(true)
    service
      .get({ reference: { id: credentialId } })
      .then((details) => {
        if (!cancelled) setFields(details.fields.slice().sort((a, b) => a.sortOrder - b.sortOrder))
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : "Credential fields could not be loaded.")
      })
      .finally(() => {
        if (!cancelled) setFieldsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [selection.credentialId, service])

  return (
    <div className="grid gap-2">
      <div className="flex items-center justify-between gap-2">
        <Label className="flex items-center gap-1.5">
          <KeyRound className="size-3.5" aria-hidden="true" /> Credential reference
        </Label>
        {selection.credentialId ? (
          <Button type="button" variant="ghost" size="xs" disabled={disabled} onClick={() => onChange({})}>
            Clear
          </Button>
        ) : null}
      </div>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger
          render={
            <Button
              type="button"
              variant="outline"
              className="w-full justify-between"
              disabled={disabled}
            />
          }
        >
          <span className="truncate">
            {selection.credentialName ?? selection.credentialId ?? "Search credentials…"}
          </span>
          <KeyRound className="size-3.5 opacity-60" aria-hidden="true" />
        </PopoverTrigger>
        <PopoverContent className="w-[min(22rem,calc(100vw-2rem))] p-0" align="start">
          <Command>
            <CommandInput placeholder="Search credentials…" />
            <CommandList>
              {loading ? (
                <div className="grid gap-2 p-3" aria-busy="true" aria-label="Loading credentials">
                  <Skeleton className="h-6 w-full" />
                  <Skeleton className="h-6 w-full" />
                  <Skeleton className="h-6 w-2/3" />
                </div>
              ) : error ? (
                <Alert variant="destructive" className="m-2">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              ) : credentials.length === 0 ? (
                <CommandEmpty>No credentials in this vault.</CommandEmpty>
              ) : null}
              {!loading && !error && credentialsTotal > credentials.length ? (
                <p className="px-3 py-2 text-xs text-muted-foreground">
                  Showing {credentials.length} of {credentialsTotal} credentials. The search covers
                  only this first page.
                </p>
              ) : null}
              {!loading && !error ? (
                <CommandGroup heading="Credentials">
                  {credentials.map((credential) => (
                    <CommandItem
                      key={credential.id}
                      value={`${credential.name} ${credential.id}`}
                      data-checked={credential.id === selection.credentialId}
                      onSelect={() => {
                        onChange({ credentialId: credential.id, credentialName: credential.name })
                        setOpen(false)
                      }}
                    >
                      <span className="truncate">{credential.name}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              ) : null}
            </CommandList>
          </Command>
        </PopoverContent>
      </Popover>
      {selection.credentialId ? (
        <div className="grid gap-1.5">
          <Label htmlFor="credential-field-key">Field</Label>
          <Select
            value={selection.fieldKey ?? ""}
            onValueChange={(value) => {
              const fieldKey = value ?? ""
              const field = fields.find((candidate) => candidate.key === fieldKey)
              onChange({ ...selection, fieldKey, fieldLabel: field?.label })
            }}
          >
            <SelectTrigger id="credential-field-key" className="w-full" disabled={disabled || fieldsLoading}>
              <SelectValue placeholder={fieldsLoading ? "Loading fields…" : "Choose a field"} />
            </SelectTrigger>
            <SelectContent>
              {fields.map((field) => (
                <SelectItem key={field.key} value={field.key}>
                  {field.label} <span className="font-mono text-xs text-muted-foreground">{field.key}</span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {!fieldsLoading && fields.length === 0 ? (
            <p className="text-xs text-muted-foreground">This credential has no referenceable fields.</p>
          ) : null}
        </div>
      ) : null}
      <p className="text-xs text-muted-foreground">
        Only the credential id and field key are stored. The referenced secret is resolved at execution time
        under the field&apos;s reveal policy.
      </p>
    </div>
  )
}
