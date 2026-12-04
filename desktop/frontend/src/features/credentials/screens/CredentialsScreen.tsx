import { useCallback, useEffect, useMemo, useRef, useState } from "react"

import { Alert, AlertDescription } from "@/components/ui/alert"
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
import { ScrollArea } from "@/components/ui/scroll-area"
import type {
  CredentialDetails,
  CredentialListPage,
  CredentialListRequest,
  CredentialSummary,
  CredentialTemplateMetadata,
  VaultSummary,
} from "../contracts"
import type { CredentialService } from "../service"
import { CredentialDetailsPane } from "../components/CredentialDetailsPane"
import { CredentialEditor } from "../components/CredentialEditor"
import { CredentialList } from "../components/CredentialList"
import { CredentialToolbar } from "../components/CredentialToolbar"
import { OrganizationSidebar, createTauriOrganizationService, type OrganizationSelection } from "@/features/organization"
import { BulkActionsBar } from "@/features/organization/components/BulkActionsBar"

export function CredentialsScreen({
  service,
  activeVaultId,
  onVaultSwitch,
}: {
  service: CredentialService
  activeVaultId?: string
  onVaultSwitch?: (vaultId: string) => void
}) {
  // Credential operations are scoped to the vault selected at unlock, so the
  // list request never carries a caller-chosen vault filter: the engine's
  // active-vault scope is authoritative and no selection here may produce a
  // cross-vault operation.
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const [organizationSelection, setOrganizationSelection] = useState<OrganizationSelection>({ kind: "all" })
  const [checkedIds, setCheckedIds] = useState<ReadonlySet<string>>(new Set())
  const [filters, setFilters] = useState<CredentialListRequest>({
    sort: "name",
    direction: "ascending",
    limit: 100,
  })
  const [pendingVaultSwitch, setPendingVaultSwitch] = useState<string | null>(null)
  const [query, setQuery] = useState("")
  const [submittedQuery, setSubmittedQuery] = useState("")
  const [page, setPage] = useState<CredentialListPage | null>(null)
  const [vaults, setVaults] = useState<VaultSummary[]>([])
  const [templates, setTemplates] = useState<CredentialTemplateMetadata[]>([])
  const [selected, setSelected] = useState<CredentialSummary | null>(null)
  const [details, setDetails] = useState<CredentialDetails | null>(null)
  const [loadingList, setLoadingList] = useState(true)
  const [loadingDetails, setLoadingDetails] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editorExisting, setEditorExisting] = useState<CredentialDetails | null>(null)
  const listRequest = useRef(0)
  const detailsRequest = useRef(0)

  useEffect(() => {
    const timeout = window.setTimeout(() => {
      setSubmittedQuery(query.trim())
      setFilters((current) => ({ ...current, offset: 0 }))
    }, 250)
    return () => window.clearTimeout(timeout)
  }, [query])

  const refresh = useCallback(async () => {
    const requestId = ++listRequest.current
    setLoadingList(true)
    try {
      const request = {
        ...filters,
        ...(submittedQuery ? { query: submittedQuery } : {}),
      }
      const [list, vaultList] = await Promise.all([
        service.list(request),
        service.vaults().catch(() => [] as VaultSummary[]),
      ])
      if (requestId !== listRequest.current) {
        return
      }
      setPage(list)
      setVaults(vaultList)
      setError(null)
    } catch (cause) {
      if (requestId === listRequest.current) {
        setError(cause instanceof Error ? cause.message : "Failed to load credentials.")
      }
    } finally {
      if (requestId === listRequest.current) {
        setLoadingList(false)
      }
    }
  }, [filters, submittedQuery, service])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    service
      .templateList()
      .then(setTemplates)
      .catch(() => setTemplates([]))
  }, [service])

  useEffect(() => {
    setFilters((current) => {
      const next = { ...current, offset: 0 }
      delete next.folder
      delete next.unfiled
      delete next.tags
      delete next.tagMatch
      delete next.withoutTags
      delete next.includeDescendants
      if (organizationSelection.kind === "folder") {
        next.folder = organizationSelection.folder.id
        next.includeDescendants = true
      } else if (organizationSelection.kind === "unfiled") {
        next.unfiled = true
      } else if (organizationSelection.kind === "tag") {
        next.tags = [organizationSelection.tag.name]
        next.tagMatch = "all"
      }
      return next
    })
  }, [organizationSelection])


  const loadDetails = useCallback(
    async (item: CredentialSummary) => {
      const requestId = ++detailsRequest.current
      setLoadingDetails(true)
      try {
        const result = await service.get({
          reference: { id: item.id },
          vaultId: item.vaultId,
        })
        if (requestId !== detailsRequest.current) {
          return
        }
        setDetails(result)
        setError(null)
      } catch (cause) {
        if (requestId === detailsRequest.current) {
          setDetails(null)
          setError(cause instanceof Error ? cause.message : "Failed to load credential.")
        }
      } finally {
        if (requestId === detailsRequest.current) {
          setLoadingDetails(false)
        }
      }
    },
    [service],
  )

  function select(item: CredentialSummary) {
    setSelected(item)
    void loadDetails(item)
  }

  function refreshSelected() {
    void refresh()
    if (selected) {
      void loadDetails(selected)
    }
  }

  return (
    <div className="flex h-full flex-col">
      <CredentialToolbar
        query={query}
        activeVaultId={activeVaultId}
        templateId={filters.templateId}
        sort={filters.sort ?? "name"}
        direction={filters.direction ?? "ascending"}
        vaults={vaults}
        templates={templates}
        refreshing={loadingList}
        onQueryChange={setQuery}
        onVaultSwitch={(vaultId) => {
          if (onVaultSwitch) {
            setPendingVaultSwitch(vaultId)
          }
        }}
        onTemplateChange={(value) =>
          setFilters((f) => ({ ...f, templateId: value, offset: 0 }))
        }
        onSortChange={(sort, direction) =>
          setFilters((f) => ({ ...f, sort, direction, offset: 0 }))
        }
        onRefresh={() => void refresh()}
        onCreate={() => {
          setEditorExisting(null)
          setEditorOpen(true)
        }}
      />
      {error ? (
        <Alert variant="destructive" className="m-3 mb-0">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      <BulkActionsBar
        service={organizationService}
        selected={(page?.items ?? []).filter((item) => checkedIds.has(item.id))}
        onClear={() => setCheckedIds(new Set())}
        onChanged={refreshSelected}
      />
      <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[220px_minmax(220px,300px)_1fr]">
        <div className="hidden min-h-0 border-r lg:flex lg:flex-col">
          <OrganizationSidebar
            service={organizationService}
            selection={organizationSelection}
            selectedCredential={selected}
            onSelect={setOrganizationSelection}
            onChanged={refreshSelected}
          />
        </div>
        <div className="flex min-h-0 flex-col border-b lg:border-b-0 lg:border-r">
          <ScrollArea className="max-h-72 lg:max-h-none lg:flex-1">
            <CredentialList
              items={page?.items ?? null}
              loading={loadingList}
              selectedId={selected?.id}
              checkedIds={checkedIds}
              onToggleChecked={(item, checked) =>
                setCheckedIds((current) => {
                  const next = new Set(current)
                  if (checked) next.add(item.id)
                  else next.delete(item.id)
                  return next
                })
              }
              onSelect={select}
            />
          </ScrollArea>
          {page && page.total > (page.limit || 1) ? (
            <div className="flex items-center justify-between gap-2 border-t p-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={(filters.offset ?? 0) === 0 || loadingList}
                onClick={() =>
                  setFilters((current) => ({
                    ...current,
                    offset: Math.max(
                      0,
                      (current.offset ?? 0) - (current.limit ?? 100),
                    ),
                  }))
                }
              >
                Previous
              </Button>
              <span className="text-xs text-muted-foreground">
                {Math.min(page.offset + 1, page.total)}–
                {Math.min(page.offset + page.items.length, page.total)} of {page.total}
              </span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={page.offset + page.items.length >= page.total || loadingList}
                onClick={() =>
                  setFilters((current) => ({
                    ...current,
                    offset: (current.offset ?? 0) + (current.limit ?? 100),
                  }))
                }
              >
                Next
              </Button>
            </div>
          ) : null}
        </div>
        <ScrollArea>
          <CredentialDetailsPane
            credential={details}
            loading={loadingDetails}
            service={service}
            onChanged={refreshSelected}
            onRemoved={() => {
              setSelected(null)
              setDetails(null)
              void refresh()
            }}
            onEdit={() => {
              setEditorExisting(details)
              setEditorOpen(true)
            }}
          />
        </ScrollArea>
      </div>
      <CredentialEditor
        open={editorOpen}
        templates={templates}
        existing={editorExisting}
        vaultId={activeVaultId}
        service={service}
        onClose={() => setEditorOpen(false)}
        onSaved={refreshSelected}
      />
      <AlertDialog
        open={pendingVaultSwitch !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPendingVaultSwitch(null)
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Switch vault?</AlertDialogTitle>
            <AlertDialogDescription>
              Credential operations are scoped to the one vault selected at unlock.
              Switching to vault{" "}
              <code className="font-mono text-xs">{pendingVaultSwitch}</code> locks the
              current session; you will need the master passphrase again. Unsaved edits
              are discarded.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Stay in this vault</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                const target = pendingVaultSwitch
                setPendingVaultSwitch(null)
                if (target && onVaultSwitch) {
                  onVaultSwitch(target)
                }
              }}
            >
              Lock and switch vault
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
