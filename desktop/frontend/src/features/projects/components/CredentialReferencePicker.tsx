import { useCallback, useEffect, useState } from "react"
import { KeyRound, ShieldCheck, TriangleAlert } from "lucide-react"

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
import type { OrganizationService } from "@/features/organization/contracts"
import { flattenFolderTree } from "@/features/organization/components/FolderPicker"
import { TagPicker } from "@/features/organization/components/TagPicker"
import { TagBadge } from "@/features/organization/components/TagBadge"
import { cn } from "@/lib/utils"
import { fieldMetaLine, fieldTypeLabel, fieldValidity } from "./field-validity"

export interface CredentialReferenceSelection {
  credentialId?: string
  fieldKey?: string
  credentialName?: string
  fieldLabel?: string
}

const ALL_FOLDERS = "__all-folders__"
const UNFILED = "__unfiled__"

/**
 * Searchable credential + field picker over the shared credential service.
 * Credential search and folder/tag filtering run server-side in Rust (the
 * picker never fetches credentials it cannot show); fields come from one
 * `credential_get` per selection and only metadata is read — no field value
 * is ever requested or stored in selection state. Field validity translates
 * the engine's resolve verdicts (value present + policies allowing
 * injection) into a label; Rust still enforces everything at save/run time.
 */
export function CredentialReferencePicker({
  service,
  organizationService,
  selection,
  onChange,
  disabled,
}: {
  service: CredentialService
  organizationService?: OrganizationService
  selection: CredentialReferenceSelection
  onChange: (next: CredentialReferenceSelection) => void
  disabled?: boolean
}) {
  const [open, setOpen] = useState(false)
  const [credentials, setCredentials] = useState<CredentialSummary[]>([])
  const [credentialsTotal, setCredentialsTotal] = useState(0)
  const [folderPaths, setFolderPaths] = useState<Map<string, string>>(new Map())
  const [fields, setFields] = useState<CredentialField[]>([])
  const [loading, setLoading] = useState(false)
  const [fieldsLoading, setFieldsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [folderFilter, setFolderFilter] = useState(ALL_FOLDERS)
  const [tagFilter, setTagFilter] = useState<string[]>([])
  const [folderTreeNodes, setFolderTreeNodes] = useState<
    Parameters<typeof flattenFolderTree>[0]
  >([])

  const loadCredentials = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const request: Parameters<CredentialService["list"]>[0] = {
        limit: 100,
        sort: "name",
        direction: "ascending",
      }
      if (folderFilter === UNFILED) request.unfiled = true
      else if (folderFilter !== ALL_FOLDERS) request.folder = folderFilter
      if (tagFilter.length > 0) {
        request.tags = tagFilter
        request.tagMatch = "any"
      }
      const page = await service.list(request)
      setCredentials(page.items)
      setCredentialsTotal(page.total)
    } catch (cause) {
      setCredentials([])
      setError(cause instanceof Error ? cause.message : "Credentials could not be loaded.")
    } finally {
      setLoading(false)
    }
  }, [service, folderFilter, tagFilter])

  useEffect(() => {
    if (open) void loadCredentials()
  }, [open, loadCredentials])

  useEffect(() => {
    if (!organizationService || !open) return
    let cancelled = false
    organizationService
      .folderTree()
      .then((nodes) => {
        if (cancelled) return
        setFolderTreeNodes(nodes)
        setFolderPaths(new Map(flattenFolderTree(nodes).map((folder) => [folder.id, folder.path])))
      })
      .catch(() => {
        if (!cancelled) {
          setFolderTreeNodes([])
          setFolderPaths(new Map())
        }
      })
    return () => {
      cancelled = true
    }
  }, [organizationService, open])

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

  const selectedField = fields.find((field) => field.key === selection.fieldKey)
  const selectedValidity = selectedField ? fieldValidity(selectedField) : null
  const folderOptions = flattenFolderTree(folderTreeNodes)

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
        <PopoverContent className="w-[min(30rem,calc(100vw-2rem))] p-0" align="start">
          <Command>
            <CommandInput placeholder="Search credentials…" />
            {organizationService ? (
              <div className="grid gap-2 border-b px-3 py-2">
                <div className="grid gap-1.5 sm:grid-cols-2">
                  <div className="grid gap-1">
                    <Label htmlFor="reference-folder-filter" className="text-xs">
                      Folder
                    </Label>
                    <Select
                      value={folderFilter}
                      onValueChange={(value) => setFolderFilter(value ?? ALL_FOLDERS)}
                    >
                      <SelectTrigger id="reference-folder-filter" className="w-full">
                        <SelectValue>
                          {folderFilter === ALL_FOLDERS
                            ? "All folders"
                            : folderFilter === UNFILED
                              ? "Unfiled (no folder)"
                              : (folderPaths.get(folderFilter) ?? "Folder")}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={ALL_FOLDERS}>All folders</SelectItem>
                        <SelectItem value={UNFILED}>Unfiled (no folder)</SelectItem>
                        {folderOptions.map((folder) => (
                          <SelectItem key={folder.id} value={folder.id}>
                            {folder.path}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="grid gap-1">
                    <Label className="text-xs">Tags</Label>
                    <TagPicker
                      service={organizationService}
                      selected={tagFilter}
                      onChange={setTagFilter}
                      allowCreate={false}
                    />
                  </div>
                </div>
              </div>
            ) : null}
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
                <CommandEmpty>No credentials match these filters.</CommandEmpty>
              ) : null}
              {!loading && !error && credentialsTotal > credentials.length ? (
                <p className="px-3 py-2 text-xs text-muted-foreground">
                  Showing {credentials.length} of {credentialsTotal} credentials. Narrow the search
                  or filters to see the rest.
                </p>
              ) : null}
              {!loading && !error ? (
                <CommandGroup heading="Credentials">
                  {credentials.map((credential) => (
                    <CommandItem
                      key={credential.id}
                      value={`${credential.name} ${credential.description ?? ""} ${credential.tags.join(" ")} ${folderPaths.get(credential.folderId ?? "") ?? ""}`}
                      data-checked={credential.id === selection.credentialId}
                      onSelect={() => {
                        onChange({ credentialId: credential.id, credentialName: credential.name })
                        setOpen(false)
                      }}
                    >
                      <span className="min-w-0 flex-1">
                        <span className="block truncate">{credential.name}</span>
                        {credential.folderId || credential.tags.length > 0 ? (
                          <span className="mt-0.5 flex flex-wrap items-center gap-1">
                            {credential.folderId ? (
                              <span className="text-xs text-muted-foreground">
                                {folderPaths.get(credential.folderId) ?? "Folder"}
                              </span>
                            ) : null}
                            {credential.tags.slice(0, 3).map((tag) => (
                              <TagBadge key={tag} tag={{ name: tag, color: undefined }} />
                            ))}
                            {credential.tags.length > 3 ? (
                              <span className="text-xs text-muted-foreground">
                                +{credential.tags.length - 3}
                              </span>
                            ) : null}
                          </span>
                        ) : null}
                      </span>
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
              {fields.map((field) => {
                const validity = fieldValidity(field)
                return (
                  <SelectItem key={field.key} value={field.key}>
                    {field.label}{" "}
                    <span className="font-mono text-xs text-muted-foreground">{field.key}</span>{" "}
                    <span className="text-xs text-muted-foreground">
                      · {fieldTypeLabel(field.fieldType)}
                    </span>{" "}
                    <span
                      className={cn(
                        "text-xs",
                        validity.usability === "usable"
                          ? "text-muted-foreground"
                          : "text-destructive",
                      )}
                    >
                      · {validity.label}
                    </span>
                  </SelectItem>
                )
              })}
            </SelectContent>
          </Select>
          {!fieldsLoading && fields.length === 0 ? (
            <p className="text-xs text-muted-foreground">This credential has no referenceable fields.</p>
          ) : null}
          {selectedField && selectedValidity ? (
            <div
              className={cn(
                "flex items-start gap-1.5 text-xs",
                selectedValidity.usability === "usable"
                  ? "text-muted-foreground"
                  : "text-destructive",
              )}
              role={selectedValidity.usability === "usable" ? undefined : "alert"}
            >
              {selectedValidity.usability === "usable" ? (
                <ShieldCheck className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <TriangleAlert className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>
                {fieldMetaLine(selectedField)}
                {selectedValidity.detail ? ` — ${selectedValidity.detail}` : ""}
              </span>
            </div>
          ) : null}
        </div>
      ) : null}
      <p className="text-xs text-muted-foreground">
        Only the credential id and field key are stored. The referenced secret is resolved at
        execution time under the field&apos;s reveal policy.
      </p>
    </div>
  )
}
