import { useCallback, useEffect, useMemo, useRef, useState } from "react"

import { PageBody } from "@/components/layout/page"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { ScrollArea } from "@/components/ui/scroll-area"
import { ArrowLeft } from "lucide-react"
import { cn } from "cn"
import type {
  CredentialDetails,
  CredentialListPage,
  CredentialListRequest,
  CredentialSummary,
  CredentialTemplateMetadata,
} from "../contracts"
import type { CredentialService } from "../service"
import type { CredentialUsageReader } from "../usage"
import { CredentialDetailsPane } from "../components/CredentialDetailsPane"
import { CredentialEditor } from "../components/CredentialEditor"
import { CredentialList } from "../components/CredentialList"
import { CredentialToolbar } from "../components/CredentialToolbar"
import { CredentialActionDialog, type CredentialActionKind, type CredentialActionRequest, type CredentialActionTarget } from "../components/CredentialActionDialog"
import type { CredentialRowMenuActions } from "../components/CredentialRowContextMenu"
import { createTauriOrganizationService, type OrganizationSelection, type OrganizationService } from "@/features/organization"
import { BulkActionsBar } from "@/features/organization/components/BulkActionsBar"
import { CredentialOrganizeDialog, type CredentialOrganizeKind, type CredentialOrganizeRequest } from "@/features/organization/components/CredentialOrganizeDialog"
import { moveCredentialsToFolder } from "@/features/organization/operations"

export function CredentialsScreen({
  service,
  organizationService: organizationServiceProp,
  activeVaultId,
  organizationSelection,
  organizationRevision = 0,
  usageReader,
  restoreSelectionId,
  onSelectionChange,
  onDirtyChange,
}: {
  service: CredentialService
  organizationService?: OrganizationService
  activeVaultId?: string
  organizationSelection: OrganizationSelection
  organizationRevision?: number
  usageReader?: CredentialUsageReader
  restoreSelectionId?: string
  onSelectionChange?: (credentialId: string) => void
  onDirtyChange?: (dirty: boolean) => void
}) {
  // Credential operations are scoped to the vault selected at unlock, so the
  // list request never carries a caller-chosen vault filter: the engine's
  // active-vault scope is authoritative and no selection here may produce a
  // cross-vault operation.
  const localOrganizationService = useMemo(() => createTauriOrganizationService(), [])
  const organizationService = organizationServiceProp ?? localOrganizationService
  const [selectionMode, setSelectionMode] = useState(false)
  const [checkedIds, setCheckedIds] = useState<ReadonlySet<string>>(new Set())
  const [filters, setFilters] = useState<CredentialListRequest>({
    sort: "name",
    direction: "ascending",
    limit: 100,
  })
  const [query, setQuery] = useState("")
  const [submittedQuery, setSubmittedQuery] = useState("")
  const [page, setPage] = useState<CredentialListPage | null>(null)
  const [templates, setTemplates] = useState<CredentialTemplateMetadata[]>([])
  const templateLabels = useMemo(
    () =>
      Object.fromEntries(
        templates.map((template) => [template.id, template.displayName]),
      ) as Record<string, string>,
    [templates],
  )
  const [selected, setSelected] = useState<CredentialSummary | null>(null)
  const [details, setDetails] = useState<CredentialDetails | null>(null)
  // Below the lg breakpoint the list and the detail pane share one column, so
  // only one of them is shown at a time: selecting a credential opens details.
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false)
  const [loadingList, setLoadingList] = useState(true)
  const [loadingDetails, setLoadingDetails] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editorExisting, setEditorExisting] = useState<CredentialDetails | null>(null)
  const [editorDirty, setEditorDirty] = useState(false)
  const [credentialAction, setCredentialAction] = useState<CredentialActionRequest | null>(null)
  const [organizeRequest, setOrganizeRequest] = useState<CredentialOrganizeRequest | null>(null)
  const listRequest = useRef(0)
  const detailsRequest = useRef(0)

  useEffect(() => {
    const timeout = window.setTimeout(() => {
      setSubmittedQuery(query.trim())
      setFilters((current) => ({ ...current, offset: 0 }))
    }, 250)
    return () => window.clearTimeout(timeout)
  }, [query])

  // A mode switch unmounts this screen, so an open dirty editor must be
  // confirmed before that happens: its plaintext draft is deliberately not
  // retained anywhere else.
  useEffect(() => {
    onDirtyChange?.(editorOpen && editorDirty)
  }, [editorOpen, editorDirty, onDirtyChange])

  const refresh = useCallback(async () => {
    const requestId = ++listRequest.current
    setLoadingList(true)
    try {
      const request = {
        ...filters,
        ...(submittedQuery ? { query: submittedQuery } : {}),
      }
      // The vault inventory only changes through vault administration, which
      // re-locks the app, so it is loaded once per service instead of on every
      // list refresh (search, filter, sort, page, and each mutation).
      const list = await service.list(request)
      if (requestId !== listRequest.current) {
        return
      }
      setPage(list)
      setError(null)
      // Bulk actions only ever act on rows the user can still see. Prune
      // selections that left the page (pagination, filter, or refresh)
      // instead of silently carrying them into an invisible operation.
      const visible = new Set(list.items.map((item) => item.id))
      setCheckedIds((current) => {
        if (current.size === 0) return current
        const next = new Set([...current].filter((id) => visible.has(id)))
        return next.size === current.size ? current : next
      })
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

  // A loaded collection always has a meaningful selection: restore the one the
  // user left behind, otherwise open the first active credential. Details are
  // metadata only; no field value is revealed by selecting.
  useEffect(() => {
    if (selected || !page) return
    const preferred = restoreSelectionId
      ? page.items.find((item) => item.id === restoreSelectionId && !item.deletedAt)
      : undefined
    const first = preferred ?? page.items.find((item) => !item.deletedAt)
    if (!first) return
    setSelected(first)
    onSelectionChange?.(first.id)
    void loadDetails(first)
  }, [loadDetails, onSelectionChange, page, restoreSelectionId, selected])

  // A filter or refresh must never leave details open for a credential that is
  // no longer part of the visible collection.
  useEffect(() => {
    if (!page || !selected) return
    if (page.items.some((item) => item.id === selected.id)) return
    setSelected(null)
    setDetails(null)
    setMobileDetailOpen(false)
  }, [page, selected])

  function select(item: CredentialSummary) {
    setSelected(item)
    setMobileDetailOpen(true)
    onSelectionChange?.(item.id)
    void loadDetails(item)
  }

  function refreshSelected() {
    void refresh()
    if (selected) {
      void loadDetails(selected)
    }
  }

  const organizationRevisionRef = useRef(organizationRevision)
  useEffect(() => {
    if (organizationRevisionRef.current === organizationRevision) return
    organizationRevisionRef.current = organizationRevision
    refreshSelected()
    // Organization mutations change folder/tag metadata: refresh in place
    // instead of remounting the workspace or re-authenticating.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [organizationRevision])

  function handleCredentialRemoved() {
    setSelected(null)
    setDetails(null)
    setMobileDetailOpen(false)
    void refresh()
  }

  // Shared credential operation invocation points. Detail-pane buttons, the
  // bulk-action bar, and row context menus all call these exact handlers, so
  // there is precisely one implementation of every operation.
  function openCredentialAction(kind: CredentialActionKind, target: CredentialActionTarget) {
    setCredentialAction({ kind, target })
  }

  function openOrganizeDialog(kind: CredentialOrganizeKind, items: CredentialSummary[]) {
    if (items.length === 0) return
    setOrganizeRequest({ kind, items })
  }

  function uncheckItems(items: CredentialSummary[]) {
    setCheckedIds((current) => {
      const next = new Set(current)
      for (const item of items) next.delete(item.id)
      return next
    })
  }

  async function moveItemsToRoot(items: CredentialSummary[]) {
    if (items.length === 0) return
    setError(null)
    try {
      await moveCredentialsToFolder(organizationService, items, undefined)
      uncheckItems(items)
      refreshSelected()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The credentials could not be moved.")
    }
  }

  async function openEditorForSummary(item: CredentialSummary) {
    setError(null)
    try {
      const result = await service.get({
        reference: { id: item.id },
        vaultId: item.vaultId,
      })
      setEditorExisting(result)
      setEditorOpen(true)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Failed to load credential.")
    }
  }

  // Standard context-menu selection behavior: opening the menu selects the
  // row, and an existing multi-selection is preserved exactly when the row
  // participates in it; otherwise the selection collapses to just the row.
  function handleRowMenuOpen(item: CredentialSummary) {
    if (selected?.id !== item.id) {
      select(item)
    }
    setCheckedIds((current) => (current.has(item.id) ? current : new Set([item.id])))
  }

  function menuTargetsFor(item: CredentialSummary): CredentialSummary[] {
    if (checkedIds.has(item.id) && checkedIds.size > 1) {
      const targets = (page?.items ?? []).filter((candidate) => checkedIds.has(candidate.id))
      if (targets.length > 1) return targets
    }
    return [item]
  }

  const rowMenuActions: CredentialRowMenuActions = {
    onMenuOpen: handleRowMenuOpen,
    targetsFor: menuTargetsFor,
    onOpen: (item) => {
      if (selected?.id !== item.id) select(item)
    },
    onEdit: (item) => void openEditorForSummary(item),
    onAction: openCredentialAction,
    onMoveToFolder: (items) => openOrganizeDialog("move", items),
    onMoveToRoot: (items) => void moveItemsToRoot(items),
    onAddTags: (items) => openOrganizeDialog("add-tags", items),
    onRemoveTags: (items) => openOrganizeDialog("remove-tags", items),
    onClearSelection: () => setCheckedIds(new Set()),
  }

  function openNewEditor() {
    setEditorExisting(null)
    setEditorOpen(true)
  }

  // An empty list has two very different causes: an empty vault (offer
  // creation) or filters that matched nothing (offer to clear them). The
  // organization selection is cleared from the sidebar, so only the search
  // and template filters are cleared here.
  const listFiltered = Boolean(
    submittedQuery || filters.templateId || organizationSelection.kind !== "all",
  )
  function clearSearchFilters() {
    setQuery("")
    setSubmittedQuery("")
    setFilters((current) => {
      const next = { ...current, offset: 0 }
      delete next.templateId
      return next
    })
  }

  return (
    <div className="flex h-full flex-col">
      <CredentialToolbar
        title={
          organizationSelection.kind === "folder"
            ? organizationSelection.folder.name
            : organizationSelection.kind === "tag"
              ? organizationSelection.tag.name
              : organizationSelection.kind === "unfiled"
                ? "Unfiled"
                : "All Credentials"
        }
        query={query}
        templateId={filters.templateId}
        sort={filters.sort ?? "name"}
        direction={filters.direction ?? "ascending"}
        templates={templates}
        refreshing={loadingList}
        selectionMode={selectionMode}
        onQueryChange={setQuery}
        onTemplateChange={(value) =>
          setFilters((f) => ({ ...f, templateId: value, offset: 0 }))
        }
        onSortChange={(sort, direction) =>
          setFilters((f) => ({ ...f, sort, direction, offset: 0 }))
        }
        onRefresh={() => void refresh()}
        onCreate={openNewEditor}
        onToggleSelectionMode={() => {
          setSelectionMode((current) => !current)
          setCheckedIds(new Set())
        }}
      />
      {error ? (
        <PageBody className="flex-none py-3">
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        </PageBody>
      ) : null}
      {selectionMode ? (
        <BulkActionsBar
          selected={(page?.items ?? []).filter((item) => checkedIds.has(item.id))}
          onOrganize={openOrganizeDialog}
          onMoveToRoot={(items) => void moveItemsToRoot(items)}
          onClear={() => setCheckedIds(new Set())}
        />
      ) : null}
      <div className="flex min-h-0 flex-1 flex-col lg:grid lg:grid-cols-[minmax(260px,320px)_minmax(0,1fr)]">
        <div
          className={cn(
            "min-h-0 flex-col border-b lg:flex lg:border-b-0 lg:border-r",
            mobileDetailOpen ? "hidden lg:flex" : "flex flex-1",
          )}
        >
          <ScrollArea className="min-h-0 flex-1">
            <CredentialList
              items={page?.items ?? null}
              loading={loadingList}
              selectedId={selected?.id}
              selectionMode={selectionMode}
              checkedIds={checkedIds}
              templateLabels={templateLabels}
              onToggleChecked={(item, checked) =>
                setCheckedIds((current) => {
                  const next = new Set(current)
                  if (checked) next.add(item.id)
                  else next.delete(item.id)
                  return next
                })
              }
              onSelect={select}
              onCreate={openNewEditor}
              filtered={listFiltered}
              onClearFilters={clearSearchFilters}
              menuActions={rowMenuActions}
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
        <div className={cn("min-h-0 flex-col lg:flex", mobileDetailOpen ? "flex flex-1" : "hidden")}>
          <div className="flex items-center border-b px-3 py-1.5 lg:hidden">
            <Button type="button" variant="ghost" size="sm" onClick={() => setMobileDetailOpen(false)}>
              <ArrowLeft className="size-4" aria-hidden="true" /> Back to list
            </Button>
          </div>
          <ScrollArea className="min-h-0 flex-1">
            <CredentialDetailsPane
              credential={details}
              loading={loadingDetails}
              service={service}
              usageReader={usageReader}
              onChanged={refreshSelected}
              onEdit={() => {
                setEditorExisting(details)
                setEditorOpen(true)
              }}
              onCredentialAction={openCredentialAction}
            />
          </ScrollArea>
        </div>
      </div>
      <CredentialEditor
        open={editorOpen}
        templates={templates}
        existing={editorExisting}
        vaultId={activeVaultId}
        service={service}
        onClose={() => setEditorOpen(false)}
        onSaved={refreshSelected}
        onDirtyChange={setEditorDirty}
      />
      <CredentialActionDialog
        action={credentialAction}
        service={service}
        onClose={() => setCredentialAction(null)}
        onChanged={refreshSelected}
        onRemoved={handleCredentialRemoved}
      />
      <CredentialOrganizeDialog
        request={organizeRequest}
        service={organizationService}
        onClose={() => setOrganizeRequest(null)}
        onCompleted={(items) => {
          uncheckItems(items)
          refreshSelected()
        }}
      />
    </div>
  )
}
